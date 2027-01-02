package proxyme

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Requirements for the messages of the protocol as a whole: a message is one thing, not a row of fields. The proxy writes
// each reply in one piece or not at all. It reads a message in few pieces, takes no byte beyond its end, and an end of
// the connection inside a message is an error.
//
// Messages are everything that the client and the proxy exchange before relaying: greeting, username and password, GSSAPI
// authentication and protection level, command, and the replies to them. With GSSAPI each encapsulated message is one too.
//
// Source of all of them: issue #15. "Follows" and "chosen by the agents" in the comments refer to it.

// exchange is a message of the client and the reply of the proxy.
type exchange struct{ request, reply []byte }

// login is a way to authenticate with the options of loginOptions.
type login struct {
	name      string
	exchanges []exchange
	gss       bool // what follows is encapsulated
}

var (
	longUser = strings.Repeat("u", 255)
	longPass = strings.Repeat("p", 255)

	noLogin       = login{name: "no authentication", exchanges: []exchange{{[]byte{5, 1, 0}, []byte{5, 0}}}}
	passwordLogin = login{name: "username and password", exchanges: []exchange{
		{[]byte{5, 1, 2}, []byte{5, 2}},
		{credentials("user", "pass"), []byte{1, 0}},
	}}
	longestLogin = login{name: "longest greeting, username and password", exchanges: []exchange{
		{greeting(255, 2), []byte{5, 2}},
		{credentials(longUser, longPass), []byte{1, 0}},
	}}
	gssLogin = login{name: "GSSAPI", gss: true, exchanges: []exchange{
		{[]byte{5, 1, 1}, []byte{5, 1}},
		{gssMessage(gssAuthentication, []byte("token")), gssMessage(gssAuthentication, []byte("accepted"))},
		{gssMessage(gssProtection, mask([]byte{1})), gssMessage(gssProtection, mask([]byte{1}))},
	}}

	allLogins = []login{noLogin, passwordLogin, longestLogin, gssLogin}
)

// greeting offers the given number of methods. Nobody knows them except for the last one.
func greeting(methods int, last byte) []byte {
	msg := append([]byte{5, byte(methods)}, bytes.Repeat([]byte{0x80}, methods)...)
	msg[len(msg)-1] = last
	return msg
}

func credentials(user, pass string) []byte {
	msg := append([]byte{1, byte(len(user))}, user...)
	return append(append(msg, byte(len(pass))), pass...)
}

// loginOptions allows every login.
func loginOptions() Options {
	return Options{
		Authenticate: func(user, pass []byte) error {
			switch string(user) + ":" + string(pass) {
			case "user:pass", longUser + ":" + longPass:
				return nil
			}
			return errors.New("refused by the test")
		},
		GSSAPI: func() (GSSAPI, error) { return maskGSSAPI{}, nil },
	}
}

// pack gives the bytes that bring the data after the login, with GSSAPI in one message for each part.
func (l login) pack(parts ...[]byte) []byte {
	if !l.gss {
		return bytes.Join(parts, nil)
	}
	var res []byte
	for _, part := range parts {
		res = append(res, gssMessage(gssEncapsulation, mask(part))...)
	}
	return res
}

// with adds a command and its reply to the exchanges of the login.
func (l login) with(command, reply []byte) []exchange {
	return append(slices.Clone(l.exchanges), exchange{l.pack(command), l.pack(reply)})
}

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
	address4      = address{"IPv4", ipv4, []byte{192, 0, 2, 7}}
	address6      = address{"IPv6", ipv6, net.ParseIP("2001:db8::7")}
	addressName   = address{"domain name", domainName, []byte("name.example")}
	shortestName  = address{"shortest domain name", domainName, []byte("a")}
	longestName   = address{"longest domain name", domainName, []byte(strings.Repeat("n", 255))}
	allAddresses  = []address{address4, address6, addressName, shortestName, longestName}
	hostUnreached = func(int, []byte, int) (net.Conn, error) { return nil, ErrHostUnreachable }
)

// recordedConn is the proxy's end of a client connection that records how the proxy uses it.
type recordedConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte // what each call of Write was given
	before []int    // for each call of Write, how many calls of Read have ended since the previous one
	reads  int      // how many calls of Read have ended since the last Write
}

func (c *recordedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	return n, err
}

func (c *recordedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes, c.before, c.reads = append(c.writes, bytes.Clone(p)), append(c.before, c.reads), 0
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *recordedConn) readsSinceWrite() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

// recorded is a session on a recordedConn.
type recorded struct {
	*session
	conn *recordedConn
}

type startFunc func(*testing.T, serveFunc, func(net.Conn) io.ReadWriteCloser) *session

func startRecorded(t *testing.T, start startFunc, opts Options) recorded {
	t.Helper()
	conn := &recordedConn{}
	s := start(t, newSOCKS5(t, opts).Handle, func(c net.Conn) io.ReadWriteCloser {
		conn.Conn = c
		return conn
	})
	return recorded{s, conn}
}

// run sends each message after the reply to the previous one and checks the replies.
func (s recorded) run(exchanges []exchange) {
	s.t.Helper()
	for _, e := range exchanges {
		s.send(e.request...)
		if got := s.receive(len(e.reply)); !bytes.Equal(got, e.reply) {
			s.t.Fatalf("reply %x, want %x", got, e.reply)
		}
	}
}

// expectWrites lets the client leave and checks each call of Write of the whole session.
func (s recorded) expectWrites(want ...[]byte) {
	s.t.Helper()
	_ = s.client.Close()
	s.expectReturn()
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()

	sizes := func(writes [][]byte) (res []int) {
		for _, w := range writes {
			res = append(res, len(w))
		}
		return res
	}
	if !slices.EqualFunc(s.conn.writes, want, bytes.Equal) {
		s.t.Errorf("calls of Write with %v bytes, want %v; if the sizes are equal, the bytes differ",
			sizes(s.conn.writes), sizes(want))
	}
}

func replies(exchanges []exchange) (res [][]byte) {
	for _, e := range exchanges {
		res = append(res, e.reply)
	}
	return res
}

// tokenGSSAPI answers with tokens of the given size. It needs the given number of messages to accept the client.
type tokenGSSAPI struct {
	maskGSSAPI
	size   int
	rounds int
}

func (g *tokenGSSAPI) AcceptContext([]byte) (bool, []byte, error) {
	g.rounds--
	return g.rounds <= 0, pattern(g.size), nil
}

func (g *tokenGSSAPI) Encode([]byte) ([]byte, error) { return pattern(g.size), nil }

// The client connection gets each reply of the negotiation in exactly one call of Write: the reply to the greeting, also if
// no method is acceptable, to username and password, accepted or denied, and to each message of the GSSAPI authentication
// and of the protection level, with a token from 0 to 65535 bytes.
// Reason: some clients expect the whole reply in one read.
// Source: follows.
func TestWholeMessage_negotiationReplyInOneWrite(t *testing.T) {
	type testCase struct {
		name      string
		gssapi    func() (GSSAPI, error)
		exchanges []exchange
	}
	tests := []testCase{
		{name: "no acceptable method", exchanges: []exchange{{[]byte{5, 1, 0x80}, []byte{5, 0xff}}}},
		{name: "password denied", exchanges: []exchange{
			{[]byte{5, 1, 2}, []byte{5, 2}},
			{credentials("user", "wrong"), []byte{1, 0xff}},
		}},
	}
	for _, l := range allLogins {
		tests = append(tests, testCase{name: l.name, exchanges: l.exchanges})
	}
	authentication := exchange{gssMessage(gssAuthentication, []byte("token")), nil}
	for _, size := range []int{0, 1, 1<<16 - 1} {
		authentication.reply = gssMessage(gssAuthentication, pattern(size))
		tests = append(tests, testCase{
			name:   fmt.Sprintf("GSSAPI, tokens of %d bytes", size),
			gssapi: func() (GSSAPI, error) { return &tokenGSSAPI{size: size}, nil },
			exchanges: []exchange{
				gssLogin.exchanges[0],
				authentication,
				{gssLogin.exchanges[2].request, gssMessage(gssProtection, pattern(size))},
			},
		})
	}
	authentication.reply = gssMessage(gssAuthentication, pattern(10))
	tests = append(tests, testCase{
		name:      "GSSAPI, several messages of authentication",
		gssapi:    func() (GSSAPI, error) { return &tokenGSSAPI{size: 10, rounds: 3}, nil },
		exchanges: []exchange{gssLogin.exchanges[0], authentication, authentication, authentication},
	})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := loginOptions()
			if tt.gssapi != nil {
				opts.GSSAPI = tt.gssapi
			}
			s := startRecorded(t, startSession, opts)
			s.run(tt.exchanges)
			s.expectWrites(replies(tt.exchanges)...)
		})
	}
}

// localConn is a connection to a remote server with the given local address.
type localConn struct {
	net.Conn
	local net.Addr
}

func (c localConn) LocalAddr() net.Addr { return c.local }

// boundListener is a peerListener with the given address.
type boundListener struct {
	*peerListener
	addr net.Addr
}

func (l boundListener) Addr() net.Addr { return l.addr }

// testCommandReplies runs commands with every kind of reply and checks that after the login each reply was written in one
// call of Write, with GSSAPI as one encapsulated message.
func testCommandReplies(t *testing.T, l login) {
	run := func(name string, opts Options, command []byte, replies ...[]byte) {
		t.Run(l.name+", "+name, func(t *testing.T) {
			t.Parallel()
			all := loginOptions()
			all.Connect, all.Listen = opts.Connect, opts.Listen
			s := startRecorded(t, startSession, all)
			s.run(l.exchanges)
			s.send(l.pack(command)...)

			var want [][]byte
			for _, e := range l.exchanges {
				want = append(want, e.reply)
			}
			for _, reply := range replies {
				// With more messages than one this is not the whole reply, the calls of Write will show it.
				s.receive(len(l.pack(reply)))
				want = append(want, l.pack(reply))
			}
			s.expectWrites(want...)
		})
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

	for name, end := range ends {
		run("CONNECT succeeds, "+name, Options{Connect: func(int, []byte, int) (net.Conn, error) {
			_, conn := net.Pipe()
			return localConn{conn, end.addr}, nil
		}}, commandWith(connect, ipv4, address4.addr), end.reply)

		ls := boundListener{newPeerListener(), end.addr}
		ls.connect(t, end.addr)
		run("BIND succeeds, "+name, Options{Listen: func() (net.Listener, error) { return ls, nil }},
			anyPeer, end.reply, end.reply)

		closed := boundListener{newPeerListener(), end.addr}
		_ = closed.Close()
		run("BIND fails after the first reply, "+name, Options{Listen: func() (net.Listener, error) { return closed, nil }},
			anyPeer, end.reply, failed(anyPeer, sockFailure))
	}

	for _, a := range allAddresses {
		command := commandWith(connect, a.addrType, a.addr)
		run("CONNECT fails, "+a.name, Options{Connect: hostUnreached}, command, failed(command, hostUnreachable))
	}

	refused := Options{Listen: func() (net.Listener, error) { return nil, errors.New("refused by the test") }}
	for _, a := range []address{address4, address6, {"domain name", domainName, []byte("192.0.2.7")}} {
		command := commandWith(bind, a.addrType, a.addr)
		run("BIND fails, "+a.name, refused, command, failed(command, sockFailure))
	}
}

// The client connection gets each reply to a command in exactly one call of Write: to CONNECT, when it succeeds or fails,
// and to BIND, the first and the second reply and a failure. The address in it can be IPv4, IPv6 or a domain name.
// Reason: some clients expect the whole reply in one read.
// Source: follows.
func TestWholeMessage_commandReplyInOneWrite(t *testing.T) {
	testCommandReplies(t, noLogin)
	testCommandReplies(t, passwordLogin)
}

// A client that has authenticated by GSSAPI gets each reply to a command in exactly one encapsulated message, and this
// in one call of Write.
// Reason: some clients expect the whole reply in one read, and a read gives them the data of one message.
// Source: follows.
func TestWholeMessage_commandReplyInOneGSSAPIMessage(t *testing.T) {
	testCommandReplies(t, gssLogin)
}

// If the reply to a command cannot be expressed, because its address type is unknown or the length of the address does not
// fit the type, nothing is written. WriteTo returns 0 and an error that names the reason.
// Reason: the client must not get the beginning of a reply that never ends, it may say "succeeded".
// Source: chosen by the agents.
func TestWholeMessage_replyThatCannotBeExpressed(t *testing.T) {
	tests := []struct {
		addrType addressType
		size     int // of the address
		want     error
	}{
		{0, 4, errInvalidAddrType},
		{2, 4, errInvalidAddrType},
		{5, 16, errInvalidAddrType},
		{9, 0, errInvalidAddrType},
		{ipv4, 0, errInvalidAddrType},
		{ipv4, 3, errInvalidAddrType},
		{ipv4, 4, nil},
		{ipv4, 5, errInvalidAddrType},
		{ipv4, 16, errInvalidAddrType},
		{ipv6, 0, errInvalidAddrType},
		{ipv6, 4, errInvalidAddrType},
		{ipv6, 15, errInvalidAddrType},
		{ipv6, 16, nil},
		{ipv6, 17, errInvalidAddrType},
		{domainName, 1, nil},
		{domainName, 255, nil},
		{domainName, 256, errInvalidAddr},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("type %d, %d bytes", tt.addrType, tt.size), func(t *testing.T) {
			var calls, written int
			w := fakeRWCloser{fnWrite: func(p []byte) (int, error) {
				calls++
				written += len(p)
				return len(p), nil
			}}
			reply := commandReply{rep: succeeded, addressType: tt.addrType, addr: make([]byte, tt.size), port: 80}
			n, err := reply.WriteTo(w)

			if !errors.Is(err, tt.want) {
				t.Errorf("error %v, want %v", err, tt.want)
			}
			if tt.want != nil && (calls != 0 || n != 0) {
				t.Errorf("%d calls of Write with %d bytes, returned %d, want none", calls, written, n)
			}
			if tt.want == nil && (written == 0 || n != int64(written)) {
				t.Errorf("%d bytes written, returned %d, want the whole reply", written, n)
			}
		})
	}
}

// When a whole message of the client is there, the proxy takes it with at most 3 calls of Read on the connection, whatever
// its type and length are.
// Reason: each call is a system call, and the connection of a program may also set a deadline each time. 3 is what
// the longest chain of unknown lengths needs.
// Source: follows that there are few calls, the number is chosen by the agents.
func TestWholeMessage_takenInFewReads(t *testing.T) {
	const most = 3

	type testCase struct {
		name      string
		exchanges []exchange
	}
	var tests []testCase
	for _, methods := range []int{1, 2, 254, 255} {
		tests = append(tests, testCase{fmt.Sprintf("greeting with %d methods", methods),
			[]exchange{{greeting(methods, 0), []byte{5, 0}}}})
	}
	for _, sizes := range [][2]int{{1, 1}, {4, 4}, {1, 255}, {255, 1}, {255, 255}} {
		user, pass := strings.Repeat("u", sizes[0]), strings.Repeat("p", sizes[1])
		tests = append(tests, testCase{fmt.Sprintf("username of %d and password of %d bytes", sizes[0], sizes[1]),
			[]exchange{passwordLogin.exchanges[0], {credentials(user, pass), []byte{1, 0}}}})
	}
	for _, size := range []int{0, 1, 1<<16 - 1} {
		tests = append(tests, testCase{fmt.Sprintf("GSSAPI authentication with %d bytes, protection level", size),
			[]exchange{
				gssLogin.exchanges[0],
				{gssMessage(gssAuthentication, pattern(size)), gssLogin.exchanges[1].reply},
				gssLogin.exchanges[2],
			}})
	}
	for _, l := range []login{noLogin, gssLogin} {
		for _, a := range allAddresses {
			command := commandWith(connect, a.addrType, a.addr)
			tests = append(tests, testCase{"command, " + l.name + ", " + a.name,
				l.with(command, failed(command, hostUnreachable))})
		}
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := loginOptions()
			opts.Authenticate = func([]byte, []byte) error { return nil }
			opts.Connect = hostUnreached
			// without a buffer, a whole message is there as soon as the client has called Write
			s := startRecorded(t, startUnbufferedSession, opts)
			s.run(tt.exchanges)
			_ = s.client.Close()
			s.expectReturn()
			if got := slices.Max(s.conn.before); got > most {
				t.Errorf("a message was taken with %d calls of Read, want at most %d", got, most)
			}
		})
	}

	for _, size := range []int{1, 1<<16 - 1} {
		t.Run(fmt.Sprintf("GSSAPI message with %d bytes while relaying", size), func(t *testing.T) {
			t.Parallel()
			ls := listenLocal(t)
			s := startRecorded(t, startUnbufferedSession, loginOptions())
			s.run(gssLogin.exchanges)
			s.send(gssLogin.pack(commandTo(connect, ls.Addr().(*net.TCPAddr)))...)
			raw := s.client
			s.client = &gssClient{Conn: raw}
			s.expectReply(succeeded)
			server := accept(t, ls)

			data, before := pattern(size), s.conn.readsSinceWrite()
			if _, err := raw.Write(gssLogin.pack(data)); err != nil {
				t.Fatalf("client write: %v", err)
			}
			if got := receive(t, server, size); !bytes.Equal(got, data) {
				t.Fatalf("the server got %d bytes that differ from the sent ones", size)
			}
			if got := s.conn.readsSinceWrite() - before; got > most {
				t.Errorf("the message was taken with %d calls of Read, want at most %d", got, most)
			}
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
	targets := map[commandType][]address{
		connect: allAddresses,
		bind: { // all of them allow a peer on this host
			{"IPv4", ipv4, []byte{127, 0, 0, 1}},
			{"IPv6", ipv6, net.IPv6zero},
			{"domain name", domainName, []byte("127.0.0.1")},
		},
	}

	test := func(t *testing.T, l login, command commandType, to address) {
		t.Parallel()
		ls, opts := listenLocal(t), loginOptions()
		opts.Connect = func(addrType int, addr []byte, port int) (net.Conn, error) {
			if addrType != int(to.addrType) || !bytes.Equal(addr, to.addr) || port != 80 {
				return nil, fmt.Errorf("connect to %d %x %d", addrType, addr, port)
			}
			return net.Dial("tcp", ls.Addr().String())
		}
		// without a buffer, a Read gets what one Write has sent and never more
		s := startUnbufferedSession(t, newSOCKS5(t, opts).Handle, clientKinds[0].wrap)
		raw := s.client

		var input []byte
		for _, e := range l.exchanges {
			input = append(input, e.request...)
		}
		data := pattern(3000)
		first := append(commandWith(command, to.addrType, to.addr), data[:1000]...)
		input = append(input, l.pack(first, data[1000:1001], data[1001:])...)

		sent := make(chan error, 1)
		go func() {
			_ = raw.SetWriteDeadline(time.Now().Add(patience))
			for _, piece := range split(input, size) {
				if _, err := raw.Write(piece); err != nil {
					sent <- err
					return
				}
			}
			sent <- nil
		}()

		for _, e := range l.exchanges {
			if got := s.receive(len(e.reply)); !bytes.Equal(got, e.reply) {
				t.Fatalf("reply %x, want %x", got, e.reply)
			}
		}
		if l.gss {
			s.client = &gssClient{Conn: raw}
		}
		var remote net.Conn
		if addr := s.expectReply(succeeded); command == connect {
			remote = accept(t, ls)
		} else {
			peer, err := net.Dial("tcp", addr.String())
			if err != nil {
				t.Fatalf("dial the BIND address: %v", err)
			}
			t.Cleanup(func() { _ = peer.Close() })
			s.expectReply(succeeded)
			remote = peer
		}

		if got := receive(t, remote, len(data)); !bytes.Equal(got, data) {
			t.Fatal("the other side got data that differs from the sent one")
		}
		if err := <-sent; err != nil {
			t.Fatalf("client write: %v", err)
		}
		expectRelayed(t, s.client, remote)
		expectRelayed(t, remote, s.client)
	}

	for _, l := range allLogins {
		for command, addresses := range targets {
			for _, to := range addresses {
				name := map[commandType]string{connect: "CONNECT", bind: "BIND"}[command]
				t.Run(l.name+", "+name+", "+to.name, func(t *testing.T) { test(t, l, command, to) })
			}
		}
	}
}

// If the client sends further bytes together with a message, in the extreme case greeting, authentication, command and data
// in one piece, nothing is lost or taken too early: each message is understood, and the other side gets the data complete
// and in order. This holds for CONNECT and BIND, with every authentication.
// Reason: a client need not wait for the replies, and fewer reads must not become reading ahead.
// Source: follows.
func TestWholeMessage_everythingInOnePiece(t *testing.T) {
	testPieces(t, 1<<20)
}

// A message that arrives in any pieces, in the extreme case byte by byte, is understood as if it had come in one piece.
// Reason: TCP keeps no borders.
// Source: follows.
func TestWholeMessage_anyPieces(t *testing.T) {
	for _, size := range []int{1, 2, 3, 7, 100} {
		t.Run(fmt.Sprintf("%d bytes each", size), func(t *testing.T) { testPieces(t, size) })
	}
}

// When the client has sent all of a message and waits, the proxy acts on it without waiting for a further byte: it replies,
// or it refuses the message and Handle returns. This also holds if a part of the message has the length zero: a greeting
// without methods, an empty username, password or domain name, a GSSAPI message without a token.
// Reason: otherwise both sides wait for each other until HandshakeTimeout.
// Source: follows.
func TestWholeMessage_actsWithoutFurtherByte(t *testing.T) {
	// far longer than the test waits
	start := func(t *testing.T) recorded {
		opts := loginOptions()
		opts.Connect, opts.HandshakeTimeout = hostUnreached, time.Hour
		return startRecorded(t, startSession, opts)
	}

	for _, l := range allLogins {
		for _, a := range allAddresses {
			t.Run("replies, "+l.name+", "+a.name, func(t *testing.T) {
				t.Parallel()
				command := commandWith(connect, a.addrType, a.addr)
				s := start(t)
				s.run(l.exchanges)
				s.send(l.pack(command)...)
				if l.gss {
					s.client = &gssClient{Conn: s.client}
				}
				if got, want := s.receive(len(command)), failed(command, hostUnreachable); !bytes.Equal(got, want) {
					t.Errorf("reply %x, want %x", got, want)
				}
			})
		}
	}

	t.Run("replies, GSSAPI authentication without a token", func(t *testing.T) {
		t.Parallel()
		empty := exchange{gssMessage(gssAuthentication, nil), gssLogin.exchanges[1].reply}
		start(t).run([]exchange{gssLogin.exchanges[0], empty})
	})

	refused := []struct {
		name    string
		before  []exchange
		message []byte
	}{
		{"greeting without methods", nil, []byte{5, 0}},
		{"empty username", passwordLogin.exchanges[:1], credentials("", "pass")},
		{"empty password", passwordLogin.exchanges[:1], credentials("user", "")},
		{"empty username and password", passwordLogin.exchanges[:1], credentials("", "")},
		{"protection level without a token", gssLogin.exchanges[:2], gssMessage(gssProtection, nil)},
		{"empty domain name", noLogin.exchanges, commandWith(connect, domainName, nil)},
		{"empty domain name with GSSAPI", gssLogin.exchanges, gssLogin.pack(commandWith(connect, domainName, nil))},
	}
	for _, tt := range refused {
		t.Run("refuses, "+tt.name, func(t *testing.T) {
			t.Parallel()
			s := start(t)
			s.run(tt.before)
			s.send(tt.message...)
			if errs := s.expectReturn(); len(errs) != 1 {
				t.Errorf("onError got %q, want one error", errs)
			}
		})
	}
}

// A command with an unknown address type is refused as soon as its first 4 bytes are there, no further byte is waited for.
// onError gets one error about the address type.
// Reason: the length of the rest is unknown, so the client may have sent all of it.
// Source: follows.
func TestWholeMessage_unknownAddressTypeIsRefusedAtOnce(t *testing.T) {
	for _, l := range allLogins {
		for _, command := range []commandType{connect, bind} {
			for _, addrType := range []byte{0, 2, 5, 9, 255} {
				t.Run(fmt.Sprintf("%s, command %d, type %d", l.name, command, addrType), func(t *testing.T) {
					t.Parallel()
					opts := loginOptions()
					opts.HandshakeTimeout = time.Hour // far longer than the test waits
					s := startRecorded(t, startSession, opts)
					s.run(l.exchanges)
					s.send(l.pack([]byte{protoVersion, uint8(command), 0, addrType})...)
					s.expectOneError(errInvalidAddrType)
				})
			}
		}
	}
}

// endingWith is a client connection whose end of the stream is reported as another error.
type endingWith struct {
	net.Conn
	err error
}

func (c endingWith) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF { //nolint
		err = c.err
	}
	return n, err
}

// forEachEnd runs the test in parallel for a client that sends only a part of login and command and then ends the stream,
// which the proxy's Read reports as end. The part has any length from nothing up to all but the last byte. between tells
// that it ends between two messages. errs are the errors that onError has got until Handle has returned.
//
// For every client it checks that no command is carried out and that the client has got only the replies to the whole
// messages before the end.
func forEachEnd(t *testing.T, end error, test func(t *testing.T, between bool, errs []error)) {
	type input struct {
		name    string
		login   login
		command []byte // as it is sent
	}
	var inputs []input
	for _, l := range []login{noLogin, passwordLogin, gssLogin} {
		for _, a := range []address{address4, address6, addressName} {
			inputs = append(inputs, input{l.name + ", CONNECT, " + a.name, l, l.pack(commandWith(connect, a.addrType, a.addr))})
		}
		inputs = append(inputs, input{l.name + ", BIND", l, l.pack(commandTo(bind, localPeer))})
	}
	for _, size := range []int{1, 4} {
		parts := split(commandWith(connect, ipv4, address4.addr), size)
		name := fmt.Sprintf("GSSAPI, command in messages with %d bytes", size)
		inputs = append(inputs, input{name, gssLogin, gssLogin.pack(parts...)})
	}

	for _, in := range inputs {
		var all []byte
		answered := map[int][]byte{0: nil} // the replies that the client gets if it ends here, between two messages
		var got []byte
		for _, e := range in.login.exchanges {
			all, got = append(all, e.request...), append(got, e.reply...)
			answered[len(all)] = bytes.Clone(got)
		}
		all = append(all, in.command...)

		var want []byte
		for size := range len(all) {
			whole, between := answered[size]
			if between {
				want = whole
			}
			want := want

			t.Run(fmt.Sprintf("%s, %d of %d bytes", in.name, size, len(all)), func(t *testing.T) {
				t.Parallel()
				opts := loginOptions()
				opts.Connect = func(int, []byte, int) (net.Conn, error) {
					t.Error("Connect was called")
					return nil, ErrNotAllowed
				}
				opts.Listen = func() (net.Listener, error) {
					t.Error("Listen was called")
					return nil, ErrNotAllowed
				}

				conn := &recordedConn{}
				s := startSession(t, newSOCKS5(t, opts).Handle, func(c net.Conn) io.ReadWriteCloser {
					conn.Conn = endingWith{c, end}
					return conn
				})
				if err := sendAndEnd(s.client.(*net.TCPConn), all[:size]); err != nil {
					t.Fatalf("client write: %v", err)
				}
				errs := s.expectReturn()
				if got := bytes.Join(conn.writes, nil); !bytes.Equal(got, want) {
					t.Errorf("the client got %x, want %x", got, want)
				}
				test(t, between, errs)
			})
		}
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
	forEachEnd(t, io.EOF, func(t *testing.T, between bool, errs []error) {
		want, other := io.ErrUnexpectedEOF, io.EOF
		if between {
			want, other = other, want
		}
		if len(errs) != 1 || !errors.Is(errs[0], want) || errors.Is(errs[0], other) {
			t.Errorf("onError got %q, want one error that matches %q and not %q", errs, want, other)
		}
	})
}

// If Read of the client connection fails during the handshake in another way than by the end of the stream, onError gets
// exactly one error that matches this failure, also if it comes inside a message. It is not reported as an end.
// Reason: the program must see why the session has failed.
// Source: follows.
func TestWholeMessage_otherFailureKeepsItsError(t *testing.T) {
	failure := errors.New("failed by the test")
	forEachEnd(t, failure, func(t *testing.T, _ bool, errs []error) {
		if len(errs) != 1 || !errors.Is(errs[0], failure) ||
			errors.Is(errs[0], io.EOF) || errors.Is(errs[0], io.ErrUnexpectedEOF) {
			t.Errorf("onError got %q, want one error that matches only %q", errs, failure)
		}
	})
}

// If the connection of a GSSAPI client ends inside an encapsulated message while the session relays data, wherever in it,
// the other side gets the data of the whole messages before it and nothing of the cut one. Then both connections are
// closed and Handle returns, without waiting for the other direction or for IdleTimeout. An end between two messages
// is the normal end of one direction, see TestHalfClose_GSSAPI.
// Reason: relaying has failed, and this ends the session, see TestHalfClose_failureEndsSession.
// Source: follows.
func TestWholeMessage_cutGSSAPIMessageEndsRelaying(t *testing.T) {
	message := gssMessage(gssEncapsulation, mask([]byte("cut off")))

	forEachRelaying(t, func(t *testing.T, r relaying) {
		for size := 1; size < len(message); size++ {
			t.Run(fmt.Sprintf("%d of %d bytes", size, len(message)), func(t *testing.T) {
				t.Parallel()
				r := r
				r.opts.GSSAPI = loginOptions().GSSAPI
				s := r.open(t)
				s.greetGSS()
				raw := s.client.(*net.TCPConn)
				s.client = &gssClient{Conn: raw}
				server := s.relay(r.command)

				input := append(gssLogin.pack([]byte("whole, "), []byte("whole too")), message[:size]...)
				if err := sendAndEnd(raw, input); err != nil {
					t.Fatalf("client write: %v", err)
				}
				expectStream(t, server, []byte("whole, whole too"))
				s.expectHeldClosed() // although the other side has not finished
			})
		}
	})
}

// If the connection of a GSSAPI client ends inside an encapsulated message while BIND waits for its peer, the same happens
// as for an invalid message: the listener and the client connection are closed without a second reply, and Handle returns.
// onError gets exactly one error, which matches io.ErrUnexpectedEOF and not io.EOF.
// Reason: reading from the client has failed, see TestBindWait_endsWhenReadingFromClientFails. A message that was cut off
// is no ordinary end.
// Source: follows.
func TestWholeMessage_cutGSSAPIMessageEndsWaitOfBind(t *testing.T) {
	message := gssMessage(gssEncapsulation, mask([]byte("cut off")))
	empty := gssMessage(gssEncapsulation, nil)

	for name, before := range map[string][]byte{"first message": nil, "after a message without data": empty} {
		for size := 1; size < len(message); size++ {
			t.Run(fmt.Sprintf("%s, %d of %d bytes", name, size, len(message)), func(t *testing.T) {
				t.Parallel()
				w := bindWait{kind: waitKind{"GSSAPI", clientKinds[0].wrap, true}}.start(t)
				if err := sendAndEnd(w.raw.(*net.TCPConn), append(bytes.Clone(before), message[:size]...)); err != nil {
					t.Fatalf("client write: %v", err)
				}
				expectStream(t, w.client, nil)
				errs := w.expectReleased()
				if len(errs) != 1 || !errors.Is(errs[0], io.ErrUnexpectedEOF) || errors.Is(errs[0], io.EOF) {
					t.Errorf("onError got %q, want one error that matches %q and not %q", errs, io.ErrUnexpectedEOF, io.EOF)
				}
			})
		}
	}
}
