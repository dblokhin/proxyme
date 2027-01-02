package proxyme

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Requirements for the messages of the protocol as a whole: a message is one thing, not a row of fields. The proxy writes
// each reply in one piece or not at all. It reads a message in few pieces, takes no byte beyond its end, and an end of
// the connection inside a message is an error.
//
// Messages are everything that the client and the proxy exchange before relaying: greeting, username and password, GSSAPI
// authentication and protection level, command, and the replies to them. With GSSAPI each encapsulated message is one too.
//
// Source of all of them: issue #15. "Follows" and "chosen by the agents" in the comments refer to it.
//
// Where a test only observes what the proxy reads and writes, its client is a mock that never waits. The other sessions
// run in a bubble of testing/synctest over connections in memory. All tests are meant to be run with -race.

// commandWith is a command with any type of address. Its port is 80.
func commandWith(command commandType, addrType addressType, addr []byte) []byte {
	msg := []byte{protoVersion, uint8(command), 0, uint8(addrType)}
	if addrType == domainName {
		msg = append(msg, byte(len(addr)))
	}
	return append(append(msg, addr...), 0, 80)
}

// failed is the reply to a command that has failed. It repeats the address of the command.
func failed(command []byte, status commandStatus) []byte {
	reply := slices.Clone(command)
	reply[1] = uint8(status)
	return reply
}

type address struct {
	name     string
	addrType addressType
	addr     []byte
}

var (
	address4     = address{"IPv4", ipv4, []byte{192, 0, 2, 7}}
	address6     = address{"IPv6", ipv6, net.ParseIP("2001:db8::7")}
	addressName  = address{"domain name", domainName, []byte("name.example")}
	shortestName = address{"shortest domain name", domainName, []byte("a")}
	longestName  = address{"longest domain name", domainName, []byte(strings.Repeat("n", 255))}
	allAddresses = []address{address4, address6, addressName, shortestName, longestName}
)

// expectWrites makes the client connection take the given messages, each in one call of Write, and passes them on to
// then. Every other call fails the test. The arguments are checked in the calls: a matcher that does not fit would end
// the goroutine of the session.
func expectWrites(t *testing.T, conn *MockConn, then io.Writer, want ...[]byte) {
	t.Helper()
	calls := make([]any, 0, len(want)+1)
	for i, message := range want {
		calls = append(calls, conn.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
			if !bytes.Equal(message, p) {
				t.Errorf("Write %d got %d bytes, want %d; if the numbers are equal, the bytes differ", i+1, len(p), len(message))
			}
			return then.Write(p)
		}))
	}
	calls = append(calls, conn.EXPECT().Write(gomock.Any()).MaxTimes(1).DoAndReturn(func(p []byte) (int, error) {
		t.Errorf("a further Write of %d bytes after the %d expected ones", len(p), len(want))
		return 0, errors.New("refused by the test")
	}))
	gomock.InOrder(calls...)
}

// readAndWritten is a client connection of which only Read and Write are mocked.
type readAndWritten struct {
	io.Reader
	io.Writer
	io.Closer
}

func requests(exchanges []exchange) (res []byte) {
	for _, e := range exchanges {
		res = append(res, e.request...)
	}
	return res
}

func replies(exchanges []exchange) (res [][]byte) {
	for _, e := range exchanges {
		res = append(res, e.reply)
	}
	return res
}

// answering returns an implementation of GSSAPI that works as maskGSSAPI, but answers the authentication, which takes
// the given number of rounds, and the protection level with the token.
func answering(t *testing.T, token []byte, rounds int) *MockGSSAPI {
	t.Helper()
	gssapi := NewMockGSSAPI(gomock.NewController(t))
	gomock.InOrder(
		gssapi.EXPECT().AcceptContext(gomock.Any()).Times(rounds-1).Return(false, token, nil),
		gssapi.EXPECT().AcceptContext(gomock.Any()).Return(true, token, nil),
		gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode),
		gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptProtectionLevel),
		gssapi.EXPECT().Encode(gomock.Any()).Return(token, nil),
	)
	return gssapi
}

// The client connection gets each reply of the negotiation in exactly one call of Write: the reply to the greeting, also if
// no method is acceptable, to username and password, accepted or denied, and to each message of the GSSAPI authentication
// and of the protection level, with a token from 0 to 65535 bytes.
// Reason: some clients expect the whole reply in one read.
// Source: follows.
func TestWholeMessage_negotiationReplyInOneWrite(t *testing.T) {
	t.Parallel()

	type args struct {
		exchanges []exchange
	}
	type mockSet struct {
		conn   *MockConn
		gssapi GSSAPI
	}
	type test struct {
		args       args
		setupMocks func(t *testing.T, args args) mockSet
	}
	// takes makes the client send everything and then leave, and take the replies.
	takes := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockConn(gomock.NewController(t)), maskGSSAPI{}}
		expectData(ms.conn, requests(args.exchanges))
		expectWrites(t, ms.conn, io.Discard, replies(args.exchanges)...)
		ms.conn.EXPECT().Close().MaxTimes(1)
		return ms
	}

	tests := map[string]test{
		"no acceptable method": {args{[]exchange{{[]byte{5, 1, 0x80}, []byte{5, 0xff}}}}, takes},
		"password denied": {args{[]exchange{
			{[]byte{5, 1, 2}, []byte{5, 2}},
			{credentials("user", "wrong"), []byte{1, 0xff}},
		}}, takes},
	}
	for _, l := range allLogins {
		tests[l.name] = test{args{l.exchanges}, takes}
	}
	gss := func(token []byte, rounds int) test {
		exchanges := slices.Clone(gssLogin.exchanges[:1])
		for range rounds {
			exchanges = append(exchanges,
				exchange{gssMessage(gssAuthentication, []byte("token")), gssMessage(gssAuthentication, token)})
		}
		exchanges = append(exchanges, exchange{gssLogin.exchanges[2].request, gssMessage(gssProtection, token)})
		return test{args{exchanges}, func(t *testing.T, args args) mockSet {
			ms := takes(t, args)
			ms.gssapi = answering(t, token, rounds)
			return ms
		}}
	}
	for _, size := range []int{0, 1, 1<<16 - 1} {
		tests[fmt.Sprintf("GSSAPI, tokens of %d bytes", size)] = gss(pattern(size), 1)
	}
	tests["GSSAPI, several messages of authentication"] = gss(pattern(10), 3)

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t, tt.args)
			svc := &SOCKS5{auth: byAnyLogin(ms.gssapi)}

			svc.Handle(ms.conn, nil)
		})
	}
}

// testCommandReplies runs commands with every kind of reply and checks that after the login each reply was written in one
// call of Write, with GSSAPI as one encapsulated message.
func testCommandReplies(t *testing.T, l login) {
	type args struct {
		command []byte
		replies [][]byte
	}
	type mockSet struct {
		conn       *MockConn
		operations *MockOperations
	}
	type test struct {
		args       args
		setupMocks func(t *testing.T) mockSet
	}
	newMocks := func(t *testing.T) mockSet {
		ctrl := gomock.NewController(t)
		return mockSet{NewMockConn(ctrl), NewMockOperations(ctrl)}
	}
	// listens makes Listen return a listener with the address. It fails at once if closed, otherwise a peer connects.
	listens := func(addr net.Addr, closed bool) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			ms, peers := newMocks(t), newPeerListener()
			t.Cleanup(func() { _ = peers.Close() })
			if closed {
				_ = peers.Close()
			} else {
				peers.connect(t, addr)
			}
			listener := NewMockListener(gomock.NewController(t))
			listener.EXPECT().Addr().MinTimes(1).Return(addr)
			listener.EXPECT().Accept().MinTimes(1).DoAndReturn(peers.Accept)
			listener.EXPECT().Close().MinTimes(1).DoAndReturn(peers.Close)
			ms.operations.EXPECT().Listen().Return(listener, nil)
			return ms
		}
	}

	// port 0x1234 in the replies
	ends := map[string]struct {
		addr  *net.TCPAddr
		reply []byte
	}{
		"IPv4": {tcpAddr("192.0.2.9", 0x1234), []byte{5, 0, 0, 1, 192, 0, 2, 9, 0x12, 0x34}},
		"IPv6": {tcpAddr("2001:db8::9", 0x1234),
			[]byte{5, 0, 0, 4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0x12, 0x34}},
	}
	anyPeer := commandWith(bind, ipv4, net.IPv4zero.To4())

	tests := map[string]test{}
	for name, end := range ends {
		tests["CONNECT succeeds, "+name] = test{
			args: args{commandWith(connect, ipv4, address4.addr), [][]byte{end.reply}},
			setupMocks: func(t *testing.T) mockSet {
				ms := newMocks(t)
				_, conn := net.Pipe()
				ms.operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					Return(reportedConn{conn, end.addr}, nil)
				return ms
			},
		}
		tests["BIND succeeds, "+name] = test{
			args:       args{anyPeer, [][]byte{end.reply, end.reply}},
			setupMocks: listens(end.addr, false),
		}
		tests["BIND fails after the first reply, "+name] = test{
			args:       args{anyPeer, [][]byte{end.reply, failed(anyPeer, sockFailure)}},
			setupMocks: listens(end.addr, true),
		}
	}
	for _, a := range allAddresses {
		command := commandWith(connect, a.addrType, a.addr)
		tests["CONNECT fails, "+a.name] = test{
			args: args{command, [][]byte{failed(command, hostUnreachable)}},
			setupMocks: func(t *testing.T) mockSet {
				ms := newMocks(t)
				ms.operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					Return(nil, ErrHostUnreachable)
				return ms
			},
		}
	}
	for _, a := range []address{address4, address6, {"domain name", domainName, []byte("192.0.2.7")}} {
		command := commandWith(bind, a.addrType, a.addr)
		tests["BIND fails, "+a.name] = test{
			args: args{command, [][]byte{failed(command, sockFailure)}},
			setupMocks: func(t *testing.T) mockSet {
				ms := newMocks(t)
				ms.operations.EXPECT().Listen().Return(nil, errors.New("refused by the test"))
				return ms
			},
		}
	}

	for name, tt := range tests {
		t.Run(l.name+", "+name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := tt.setupMocks(t)
				svc := &SOCKS5{
					auth:    byAnyLogin(maskGSSAPI{}),
					connect: ms.operations.Connect,
					listen:  ms.operations.Listen,
				}
				want := replies(l.exchanges)
				for _, reply := range tt.args.replies {
					want = append(want, l.pack(reply))
				}

				s := startMemorySession(t, svc.Handle, func(conn net.Conn) io.ReadWriteCloser {
					ms.conn.EXPECT().Read(gomock.Any()).MinTimes(1).DoAndReturn(conn.Read)
					expectWrites(t, ms.conn, conn, want...)
					return readAndWritten{ms.conn, ms.conn, conn}
				})
				s.run(l.exchanges)
				s.send(l.pack(tt.args.command)...)
				for _, reply := range tt.args.replies {
					// With more messages than one this is not the whole reply, the calls of Write show it.
					s.receive(len(l.pack(reply)))
				}
				_ = s.client.Close()
				s.expectReturn()
			})
		})
	}
}

// The client connection gets each reply to a command in exactly one call of Write: to CONNECT, when it succeeds or fails,
// and to BIND, the first and the second reply and a failure. The address in it can be IPv4, IPv6 or a domain name.
// Reason: some clients expect the whole reply in one read.
// Source: follows.
func TestWholeMessage_commandReplyInOneWrite(t *testing.T) {
	t.Parallel()
	testCommandReplies(t, noLogin)
	testCommandReplies(t, passwordLogin)
	testCommandReplies(t, plainGSSLogin(0)) // what follows it is in plain text, see requirements_gssapi_level_test.go
}

// A client that has authenticated by GSSAPI with another agreed protection level than 0 gets each reply to a command in
// exactly one encapsulated message, and this in one call of Write.
// Reason: some clients expect the whole reply in one read, and a read gives them the data of one message.
// Source: follows.
func TestWholeMessage_commandReplyInOneGSSAPIMessage(t *testing.T) {
	t.Parallel()
	testCommandReplies(t, gssLogin)
}

// If the reply to a command cannot be expressed, because its address type is unknown or the length of the address does not
// fit the type, nothing is written. WriteTo returns 0 and an error that names the reason.
// Reason: the client must not get the beginning of a reply that never ends, it may say "succeeded".
// Source: chosen by the agents.
func TestWholeMessage_replyThatCannotBeExpressed(t *testing.T) {
	t.Parallel()

	type args struct {
		addrType addressType
		size     int // of the address
	}
	type mockSet struct {
		conn    *MockConn
		written *int
	}
	writes := func(t *testing.T) mockSet {
		ms := mockSet{NewMockConn(gomock.NewController(t)), new(int)}
		ms.conn.EXPECT().Write(gomock.Any()).MinTimes(1).DoAndReturn(func(p []byte) (int, error) {
			*ms.written += len(p)
			return len(p), nil
		})
		return ms
	}
	writesNothing := func(t *testing.T) mockSet {
		return mockSet{NewMockConn(gomock.NewController(t)), new(int)}
	}
	// fails is the check of a reply that fails with the error want.
	fails := func(want error) func(t *testing.T, ms mockSet, n int64, gotErr error) {
		return func(t *testing.T, _ mockSet, n int64, gotErr error) {
			require.ErrorIs(t, gotErr, want)
			require.Zero(t, n)
		}
	}
	succeeds := func(t *testing.T, ms mockSet, n int64, gotErr error) {
		require.NoError(t, gotErr)
		require.Equal(t, int64(*ms.written), n)
		require.NotZero(t, n)
	}

	type test struct {
		args       args
		setupMocks func(t *testing.T) mockSet
		check      func(t *testing.T, ms mockSet, n int64, gotErr error)
	}
	tests := map[string]test{
		"domain name, 256 bytes": {args{domainName, 256}, writesNothing, fails(errInvalidAddr)},
	}
	for _, a := range []args{{ipv4, 4}, {ipv6, 16}, {domainName, 1}, {domainName, 255}} {
		tests[fmt.Sprintf("type %d, %d bytes", a.addrType, a.size)] = test{a, writes, succeeds}
	}
	for _, a := range []args{
		{0, 4}, {2, 4}, {5, 16}, {9, 0}, // unknown types
		{ipv4, 0}, {ipv4, 3}, {ipv4, 5}, {ipv4, 16},
		{ipv6, 0}, {ipv6, 4}, {ipv6, 15}, {ipv6, 17},
	} {
		tests[fmt.Sprintf("type %d, %d bytes", a.addrType, a.size)] = test{a, writesNothing, fails(errInvalidAddrType)}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)
			reply := commandReply{
				rep: succeeded, addressType: tt.args.addrType, addr: make([]byte, tt.args.size), port: 80,
			}

			n, gotErr := reply.WriteTo(ms.conn)
			tt.check(t, ms, n, gotErr)
		})
	}
}

// When a whole message of the client is there, the proxy takes it with at most 3 calls of Read on the connection, whatever
// its type and length are.
// Reason: each call is a system call, and the connection of a program may also set a deadline each time. 3 is what
// the longest chain of unknown lengths needs.
// Source: follows that there are few calls, the number is chosen by the agents.
func TestWholeMessage_takenInFewReads(t *testing.T) {
	t.Parallel()
	const most = 3

	type args struct {
		exchanges []exchange
	}
	tests := map[string]struct {
		args args
	}{}
	add := func(name string, exchanges ...exchange) { tests[name] = struct{ args args }{args{exchanges}} }

	for _, methods := range []int{1, 2, 254, 255} {
		add(fmt.Sprintf("greeting with %d methods", methods), exchange{greeting(methods, 0), []byte{5, 0}})
	}
	for _, sizes := range [][2]int{{1, 1}, {4, 4}, {1, 255}, {255, 1}, {255, 255}} {
		user, pass := strings.Repeat("u", sizes[0]), strings.Repeat("p", sizes[1])
		add(fmt.Sprintf("username of %d and password of %d bytes", sizes[0], sizes[1]),
			passwordLogin.exchanges[0], exchange{credentials(user, pass), []byte{1, 0}})
	}
	for _, size := range []int{0, 1, 1<<16 - 1} {
		add(fmt.Sprintf("GSSAPI authentication with %d bytes, protection level", size),
			gssLogin.exchanges[0],
			exchange{gssMessage(gssAuthentication, pattern(size)), gssLogin.exchanges[1].reply},
			gssLogin.exchanges[2])
	}
	for _, l := range []login{noLogin, gssLogin} {
		for _, a := range allAddresses {
			command := commandWith(connect, a.addrType, a.addr)
			add("command, "+l.name+", "+a.name, l.with(command, failed(command, hostUnreachable))...)
		}
	}

	// counted makes the connection count the calls of Read that have ended. Over a connection in memory a whole message
	// is there as soon as the client has called Write.
	counted := func(t *testing.T, conn net.Conn, reads *atomic.Int32) readAndWritten {
		mock := NewMockConn(gomock.NewController(t))
		mock.EXPECT().Read(gomock.Any()).MinTimes(1).DoAndReturn(func(p []byte) (int, error) {
			defer reads.Add(1)
			return conn.Read(p)
		})
		mock.EXPECT().Write(gomock.Any()).MinTimes(1).DoAndReturn(conn.Write)
		return readAndWritten{mock, mock, conn}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations := NewMockOperations(gomock.NewController(t))
				operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).MaxTimes(1).
					Return(nil, ErrHostUnreachable)
				svc := &SOCKS5{auth: byAnyLogin(maskGSSAPI{}), connect: operations.Connect}
				svc.auth[typeLogin] = &usernameAuth{authenticator: func([]byte, []byte) error { return nil }}

				var reads atomic.Int32
				s := startMemorySession(t, svc.Handle, func(conn net.Conn) io.ReadWriteCloser {
					return counted(t, conn, &reads)
				})
				for i, e := range tt.args.exchanges {
					synctest.Wait() // the proxy waits for the message
					before := reads.Load()
					s.run([]exchange{e})
					synctest.Wait()
					require.LessOrEqual(t, reads.Load()-before, int32(most), "calls of Read for message %d", i+1)
				}
			})
		})
	}

	for _, size := range []int{1, 1<<16 - 1} {
		t.Run(fmt.Sprintf("GSSAPI message with %d bytes while relaying", size), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations, server := reaching(t, connect, nil)
				svc := &SOCKS5{auth: byGSSAPI(maskGSSAPI{}), connect: operations.Connect}

				var reads atomic.Int32
				s := startMemorySession(t, svc.Handle, func(conn net.Conn) io.ReadWriteCloser {
					return counted(t, conn, &reads)
				})
				s.greetGSS()
				s.client = &gssClient{Conn: s.client}
				s.reach(connect)

				synctest.Wait()
				before, data := reads.Load(), pattern(size)
				s.send(data...)
				require.True(t, bytes.Equal(data, receive(t, server, size)), "the server got other data")
				synctest.Wait()
				require.LessOrEqual(t, reads.Load()-before, int32(most), "calls of Read for the message")
			})
		})
	}
}

// split divides data into pieces of the given size.
func split(data []byte, size int) [][]byte {
	return slices.Collect(slices.Chunk(data, size))
}

// testPieces lets a client send everything without waiting for any reply: login, command and data for the other side, each
// call of Write with the given number of bytes. It checks that the proxy understands each message and that the other side
// gets the data complete and in order, followed by what the client sends later.
func testPieces(t *testing.T, size int) {
	type args struct {
		login   login
		command commandType
		to      address
	}
	tests := map[string]struct {
		args args
	}{}
	for _, l := range allLogins {
		for _, to := range allAddresses {
			tests[l.name+", CONNECT, "+to.name] = struct{ args args }{args{l, connect, to}}
		}
		for _, to := range []address{ // all of them allow namedPeer
			{"IPv4", ipv4, namedPeer.IP.To4()},
			{"IPv6", ipv6, net.IPv6zero},
			{"domain name", domainName, []byte(namedPeer.IP.String())},
		} {
			tests[l.name+", BIND, "+to.name] = struct{ args args }{args{l, bind, to}}
		}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l, command, to := tt.args.login, tt.args.command, tt.args.to
				operations, remote := reaching(t, command, nil)
				svc := &SOCKS5{
					auth:   byAnyLogin(maskGSSAPI{}),
					listen: operations.Listen,
					connect: func(ctx context.Context, addrType int, addr []byte, port int) (net.Conn, error) {
						assert.Equal(t, int(to.addrType), addrType)
						assert.Equal(t, []byte(to.addr), addr)
						assert.Equal(t, 80, port)
						return operations.Connect(ctx, int(ipv4), namedPeer.IP.To4(), namedPeer.Port)
					},
				}
				data := pattern(3000)
				first := append(commandWith(command, to.addrType, to.addr), data[:1000]...)
				input := append(requests(l.exchanges), l.pack(first, data[1000:1001], data[1001:])...)

				// in memory, a Read gets what one Write has sent and never more
				s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
				raw, sent := s.client, make(chan error, 1)
				go func() {
					for _, piece := range split(input, size) {
						if _, err := raw.Write(piece); err != nil {
							sent <- err
							return
						}
					}
					sent <- nil
				}()

				for _, e := range l.exchanges {
					require.Equal(t, e.reply, s.receive(len(e.reply)))
				}
				if l.gss {
					s.client = &gssClient{Conn: raw}
				}
				s.expectReply(succeeded)
				if command == bind {
					s.expectReply(succeeded)
				}
				require.True(t, bytes.Equal(data, receive(t, remote, len(data))), "the other side got other data")
				require.NoError(t, <-sent, "client write")
				expectRelayed(t, s.client, remote)
				expectRelayed(t, remote, s.client)
			})
		})
	}
}

// If the client sends further bytes together with a message, in the extreme case greeting, authentication, command and data
// in one piece, nothing is lost or taken too early: each message is understood, and the other side gets the data complete
// and in order. This holds for CONNECT and BIND, with every authentication.
// Reason: a client need not wait for the replies, and fewer reads must not become reading ahead.
// Source: follows.
func TestWholeMessage_everythingInOnePiece(t *testing.T) {
	t.Parallel()
	testPieces(t, 1<<20)
}

// A message that arrives in any pieces, in the extreme case byte by byte, is understood as if it had come in one piece.
// Reason: TCP keeps no borders.
// Source: follows.
func TestWholeMessage_anyPieces(t *testing.T) {
	t.Parallel()
	for _, size := range []int{1, 2, 3, 7, 100} {
		t.Run(fmt.Sprintf("%d bytes each", size), func(t *testing.T) {
			t.Parallel()
			testPieces(t, size)
		})
	}
}

// When the client has sent all of a message and waits, the proxy acts on it without waiting for a further byte: it replies,
// or it refuses the message and Handle returns. This also holds if a part of the message has the length zero: a greeting
// without methods, an empty username, password or domain name, a GSSAPI message without a token. The refusal of an empty
// username or password is X'01' X'FF', see TestPasswordLogin_invalidRequest.
// Reason: otherwise both sides wait for each other until HandshakeTimeout.
// Source: follows, the reply to an empty username or password from issue #43.
func TestWholeMessage_actsWithoutFurtherByte(t *testing.T) {
	t.Parallel()

	type args struct {
		before  []exchange
		message []byte
	}
	type test struct {
		args  args
		check func(t *testing.T, s *session, args args)
	}
	// replies checks that the proxy answers the message while the client waits.
	replies := func(reply []byte) func(t *testing.T, s *session, args args) {
		return func(t *testing.T, s *session, args args) {
			s.run([]exchange{{args.message, reply}})
		}
	}
	// refuses checks that the session ends while the client waits.
	refuses := func(t *testing.T, s *session, args args) {
		s.sendRest(args.message)
		require.Len(t, s.expectReturn(), 1, "calls of onError")
	}
	// denies checks in addition that the client gets the failure of RFC 1929.
	denies := func(t *testing.T, s *session, args args) {
		require.Equal(t, []byte{1, 0xff}, s.sendRest(args.message))
		require.Len(t, s.expectReturn(), 1, "calls of onError")
	}

	tests := map[string]test{
		"replies, GSSAPI authentication without a token": {
			args{gssLogin.exchanges[:1], gssMessage(gssAuthentication, nil)}, replies(gssLogin.exchanges[1].reply)},
		"refuses, greeting without methods": {args{nil, []byte{5, 0}}, refuses},
		"refuses, empty username":           {args{passwordLogin.exchanges[:1], credentials("", "pass")}, denies},
		"refuses, empty password":           {args{passwordLogin.exchanges[:1], credentials("user", "")}, denies},
		"refuses, empty username and password": {
			args{passwordLogin.exchanges[:1], credentials("", "")}, denies},
		"refuses, protection level without a token": {
			args{gssLogin.exchanges[:2], gssMessage(gssProtection, nil)}, refuses},
		"refuses, empty domain name": {
			args{noLogin.exchanges, commandWith(connect, domainName, nil)}, refuses},
		"refuses, empty domain name with GSSAPI": {
			args{gssLogin.exchanges, gssLogin.pack(commandWith(connect, domainName, nil))}, refuses},
	}
	for _, l := range allLogins {
		for _, a := range allAddresses {
			command := commandWith(connect, a.addrType, a.addr)
			tests["replies, "+l.name+", "+a.name] = test{
				args{l.exchanges, l.pack(command)}, replies(l.pack(failed(command, hostUnreachable)))}
		}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations := NewMockOperations(gomock.NewController(t))
				operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).MaxTimes(1).
					Return(nil, ErrHostUnreachable)
				svc := &SOCKS5{
					auth:             byAnyLogin(maskGSSAPI{}),
					connect:          operations.Connect,
					handshakeTimeout: time.Hour, // far longer than the test waits
				}

				s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
				s.run(tt.args.before)
				tt.check(t, s, tt.args)
			})
		})
	}
}

// A command with an unknown address type is refused as soon as its first 4 bytes are there, no further byte is waited for.
// onError gets one error about the address type.
// Reason: the length of the rest is unknown, so the client may have sent all of it.
// Source: follows.
func TestWholeMessage_unknownAddressTypeIsRefusedAtOnce(t *testing.T) {
	t.Parallel()

	type args struct {
		login    login
		command  commandType
		addrType byte
	}
	tests := map[string]struct {
		args args
	}{}
	for _, l := range allLogins {
		for _, command := range []commandType{connect, bind} {
			for _, addrType := range []byte{0, 2, 5, 9, 255} {
				tests[fmt.Sprintf("%s, command %d, type %d", l.name, command, addrType)] =
					struct{ args args }{args{l, command, addrType}}
			}
		}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations := uncalled(t)
				svc := &SOCKS5{
					auth:             byAnyLogin(maskGSSAPI{}),
					connect:          operations.Connect,
					listen:           operations.Listen,
					handshakeTimeout: time.Hour, // far longer than the test waits
				}

				s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
				s.run(tt.args.login.exchanges)
				s.sendRest(tt.args.login.pack([]byte{protoVersion, uint8(tt.args.command), 0, tt.args.addrType}))
				s.expectOneError(errInvalidAddrType)
			})
		})
	}
}

// forEachEnd runs the test in parallel for a client that sends only a part of login and command and then ends the stream,
// which the proxy's Read reports as end. The part has any length from nothing up to all but the last byte. between tells
// that it ends between two messages. errs are the errors that onError has got until Handle has returned.
//
// For every client it checks that no command is carried out and that the client has got only the replies to the whole
// messages before the end.
func forEachEnd(t *testing.T, end error, check func(t *testing.T, between bool, errs []error)) {
	t.Helper()
	type args struct {
		sent    []byte
		replies [][]byte // to the whole messages
		between bool
	}
	type mockSet struct {
		conn       *MockConn
		operations *MockOperations
	}
	tests := map[string]struct {
		args args
	}{}
	add := func(name string, l login, command []byte) {
		all := append(requests(l.exchanges), command...)
		for size := range len(all) {
			whole, messages := 0, 0 // what of it are whole messages
			for _, e := range l.exchanges {
				if whole+len(e.request) > size {
					break
				}
				whole += len(e.request)
				messages++
			}
			tests[fmt.Sprintf("%s, %d of %d bytes", name, size, len(all))] = struct{ args args }{
				args{all[:size], replies(l.exchanges[:messages]), size == whole}}
		}
	}
	for _, l := range []login{noLogin, passwordLogin, gssLogin} {
		for _, a := range []address{address4, address6, addressName} {
			add(l.name+", CONNECT, "+a.name, l, l.pack(commandWith(connect, a.addrType, a.addr)))
		}
		add(l.name+", BIND", l, l.pack(commandTo(bind, localPeer)))
	}
	for _, size := range []int{1, 4} {
		parts := split(commandWith(connect, ipv4, address4.addr), size)
		add(fmt.Sprintf("GSSAPI, command in messages with %d bytes", size), gssLogin, gssLogin.pack(parts...))
	}
	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockConn(gomock.NewController(t)), uncalled(t)}
		stream := io.MultiReader(bytes.NewReader(args.sent), iotest.ErrReader(end))
		ms.conn.EXPECT().Read(gomock.Any()).MinTimes(1).DoAndReturn(stream.Read)
		expectWrites(t, ms.conn, io.Discard, args.replies...)
		ms.conn.EXPECT().Close().MaxTimes(1)
		return ms
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := setupMocks(t, tt.args)
			svc := &SOCKS5{
				auth:    byAnyLogin(maskGSSAPI{}),
				connect: ms.operations.Connect,
				listen:  ms.operations.Listen,
			}

			var errs []error
			svc.Handle(ms.conn, func(err error) { errs = append(errs, err) })
			check(t, tt.args.between, errs)
		})
	}
}

// If the connection ends during the handshake between two messages, also before the first one, onError gets exactly one
// error. It matches io.EOF and not io.ErrUnexpectedEOF.
// Reason: it is an ordinary end, such as a port check. Programs may keep it out of their logs.
// Source: follows.
//
// If it ends inside a message, after its first byte and before its last one, onError gets exactly one error that matches
// io.ErrUnexpectedEOF and not io.EOF. No command is carried out, and the client gets no further reply. With GSSAPI this
// is an end inside a GSSAPI message and also an end after a whole GSSAPI message that holds only a part of the command.
// Reason: a message that was cut off is no ordinary end.
// Source: follows for GSSAPI messages. One rule for all messages is chosen by the agents.
func TestWholeMessage_endOfConnectionDuringHandshake(t *testing.T) {
	t.Parallel()
	forEachEnd(t, io.EOF, func(t *testing.T, between bool, errs []error) {
		want, other := io.ErrUnexpectedEOF, io.EOF
		if between {
			want, other = other, want
		}
		require.Len(t, errs, 1, "calls of onError")
		require.ErrorIs(t, errs[0], want)
		require.NotErrorIs(t, errs[0], other)
	})
}

// If Read of the client connection fails during the handshake in another way than by the end of the stream, onError gets
// exactly one error that matches this failure, also if it comes inside a message. It is not reported as an end.
// Reason: the program must see why the session has failed.
// Source: follows.
func TestWholeMessage_otherFailureKeepsItsError(t *testing.T) {
	t.Parallel()
	failure := errors.New("failed by the test")
	forEachEnd(t, failure, func(t *testing.T, _ bool, errs []error) {
		require.Len(t, errs, 1, "calls of onError")
		require.ErrorIs(t, errs[0], failure)
		require.NotErrorIs(t, errs[0], io.EOF)
		require.NotErrorIs(t, errs[0], io.ErrUnexpectedEOF)
	})
}

// If the connection of a GSSAPI client ends inside an encapsulated message while the session relays data, wherever in it,
// the other side gets the data of the whole messages before it and nothing of the cut one. Then both connections are
// closed and Handle returns, without waiting for the other direction or for IdleTimeout. An end between two messages
// is the normal end of one direction, see TestHalfClose_GSSAPI.
// Reason: relaying has failed, and this ends the session, see TestHalfClose_failureEndsSession.
// Source: follows.
func TestWholeMessage_cutGSSAPIMessageEndsRelaying(t *testing.T) {
	t.Parallel()
	message := gssMessage(gssEncapsulation, mask([]byte("cut off")))

	for name, relay := range relayCases {
		for size := 1; size < len(message); size++ {
			t.Run(fmt.Sprintf("%s, %d of %d bytes", name, size, len(message)), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					operations, remote := reaching(t, relay.command, nil)
					svc := &SOCKS5{
						auth:        byGSSAPI(maskGSSAPI{}),
						connect:     operations.Connect,
						listen:      operations.Listen,
						idleTimeout: relay.idleTimeout,
					}

					s := startGSSSession(t, svc.Handle)
					s.reach(relay.command)
					sent := make(chan error, 1)
					go func() {
						sent <- sendAndEnd(s.raw, append(gssLogin.pack([]byte("whole, "), []byte("whole too")), message[:size]...))
					}()
					expectAfter(t, 0, func() {
						expectStream(t, remote, []byte("whole, whole too"))
						s.expectBothClosed(s.raw, remote) // although the other side has not finished
					})
					require.NoError(t, <-sent, "client write")
				})
			})
		}
	}
}

// If the connection of a GSSAPI client ends inside an encapsulated message while BIND waits for its peer, the same happens
// as for an invalid message: the listener and the client connection are closed without a second reply, and Handle returns.
// onError gets exactly one error, which matches io.ErrUnexpectedEOF and not io.EOF.
// Reason: reading from the client has failed, see TestBindWait_endsWhenReadingFromClientFails. A message that was cut off
// is no ordinary end.
// Source: follows.
func TestWholeMessage_cutGSSAPIMessageEndsWaitOfBind(t *testing.T) {
	t.Parallel()
	message := gssMessage(gssEncapsulation, mask([]byte("cut off")))
	empty := gssMessage(gssEncapsulation, nil)

	for name, before := range map[string][]byte{"first message": nil, "after a message without data": empty} {
		for size := 1; size < len(message); size++ {
			t.Run(fmt.Sprintf("%s, %d of %d bytes", name, size, len(message)), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					w := peerWait{kind: waitKind{"GSSAPI", clientKinds[0].wrap, true}}.start(t)
					expectAfter(t, 0, func() {
						require.NoError(t, sendAndEnd(w.raw.(endingConn), append(bytes.Clone(before), message[:size]...)))
						expectStream(t, w.client, nil)
						errs := w.expectReleased()
						require.Len(t, errs, 1, "calls of onError")
						require.ErrorIs(t, errs[0], io.ErrUnexpectedEOF)
						require.NotErrorIs(t, errs[0], io.EOF)
					})
				})
			})
		}
	}
}
