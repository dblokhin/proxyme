package proxyme

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Requirements for the authentication by GSSAPI: a client is authenticated only when AcceptContext has returned
// complete=true. The output token says nothing about this, it is only what the client gets.
//
// The signature of AcceptContext has room for contradictions, such as "not complete" without a token. Only complete
// decides in all of them, because a mistake here would let a client in without authentication.
//
// Source of all of them: chosen by the agents in issue #13, on the basis of RFC 1961, sections 3.6 and 3.8.
//
// Each session of this file runs in a bubble of testing/synctest over connections in memory. All tests are meant to be
// run with -race.

// contextAnswer is what one call of AcceptContext returns.
type contextAnswer struct {
	complete bool
	token    []byte
	err      error
}

// clientToken is what the client sends in the given round of the authentication, counted from 0. It differs from all
// others, in most cases also in its length.
func clientToken(round int) []byte {
	token := fmt.Sprintf("t%d", round+1)
	if round%2 == 0 {
		token += " of the client"
	}
	return []byte(token)
}

// clientRounds are the greeting and one round for each answer: the client sends the next token and gets exactly
// the output token in an authentication message.
func clientRounds(answers []contextAnswer) []exchange {
	res := slices.Clone(gssLogin.exchanges[:1])
	for i, answer := range answers {
		res = append(res, exchange{
			gssMessage(gssAuthentication, clientToken(i)),
			gssMessage(gssAuthentication, answer.token),
		})
	}
	return res
}

// expectRounds makes AcceptContext give the answers one after another and checks that it gets the token of each round.
// The order is up to the caller. The arguments are checked in the calls: a matcher that does not fit would end
// the goroutine of the session.
func expectRounds(t *testing.T, gssapi *MockGSSAPI, answers []contextAnswer) []any {
	t.Helper()
	calls := make([]any, len(answers))
	for i, answer := range answers {
		calls[i] = gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(func(token []byte) (bool, []byte, error) {
			assert.Equal(t, string(clientToken(i)), string(token), "the token of round %d", i+1)
			return answer.complete, answer.token, answer.err
		})
	}
	return calls
}

// expectNoFurtherCall makes every call that is not expected so far fail the test. The call returns an error, so
// the session still comes to its end. Without an expectation gomock would end its goroutine in the middle of the call.
func expectNoFurtherCall(t *testing.T, gssapi *MockGSSAPI) {
	t.Helper()
	unwanted := func(name string) error {
		t.Errorf("%s was called, although it must not be", name)
		return errors.New("refused by the test")
	}
	gssapi.EXPECT().AcceptContext(gomock.Any()).MaxTimes(1).
		DoAndReturn(func([]byte) (bool, []byte, error) { return false, nil, unwanted("AcceptContext") })
	gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).MaxTimes(1).
		DoAndReturn(func(byte) (byte, error) { return 0, unwanted("AcceptProtectionLevel") })
	gssapi.EXPECT().Encode(gomock.Any()).MaxTimes(1).
		DoAndReturn(func([]byte) ([]byte, error) { return nil, unwanted("Encode") })
	gssapi.EXPECT().Decode(gomock.Any()).MaxTimes(1).
		DoAndReturn(func([]byte) ([]byte, error) { return nil, unwanted("Decode") })
}

// protectionAndCommand are the messages that an authenticated client sends next.
func protectionAndCommand() []byte {
	return slices.Concat(gssLogin.exchanges[2].request, gssLogin.pack(commandTo(connect, localPeer)))
}

// The answers that do not finish the authentication.
var (
	unfinishedNil   = contextAnswer{}
	unfinishedEmpty = contextAnswer{token: []byte{}}
	unfinishedToken = contextAnswer{token: []byte("challenge")}
)

// While AcceptContext returns complete=false, the client gets the output token, and its next token goes to another call
// of AcceptContext, for any number of rounds. If there is no output token, nil or empty, the client gets
// an authentication message with a token of length zero, and the exchange goes on all the same.
// When AcceptContext returns complete=true, in the first round or a later one, the client gets the output token
// or a token of length zero, AcceptContext is not called again, and the session goes on with the protection level and
// the command.
// Reason: RFC 1961, 3.6. An implementation that needs a further token does not always have something to say to the client.
func TestGSSAuth_goesOnUntilComplete(t *testing.T) {
	t.Parallel()

	type args struct {
		answers []contextAnswer
	}
	type mockSet struct {
		gssapi     *MockGSSAPI
		operations *MockOperations
	}
	var (
		finishedNil   = contextAnswer{complete: true}
		finishedEmpty = contextAnswer{complete: true, token: []byte{}}
		finishedToken = contextAnswer{complete: true, token: []byte("ok")}
	)
	many := slices.Repeat([]contextAnswer{unfinishedToken, unfinishedNil}, 100)

	tests := map[string]struct {
		args args
	}{
		"complete at once, token":               {args{[]contextAnswer{finishedToken}}},
		"complete at once, nil":                 {args{[]contextAnswer{finishedNil}}},
		"complete at once, empty token":         {args{[]contextAnswer{finishedEmpty}}},
		"nil, then complete":                    {args{[]contextAnswer{unfinishedNil, finishedToken}}},
		"empty token, then complete":            {args{[]contextAnswer{unfinishedEmpty, finishedToken}}},
		"token, then complete":                  {args{[]contextAnswer{unfinishedToken, finishedToken}}},
		"nil, then complete with nil":           {args{[]contextAnswer{unfinishedNil, finishedNil}}},
		"token, then complete with nil":         {args{[]contextAnswer{unfinishedToken, finishedNil}}},
		"token, then complete with empty token": {args{[]contextAnswer{unfinishedToken, finishedEmpty}}},
		"nil twice, then complete":              {args{[]contextAnswer{unfinishedNil, unfinishedNil, finishedToken}}},
		"200 rounds, then complete":             {args{append(many, finishedToken)}},
	}
	// Nothing but AcceptContext is called before the authentication is complete.
	setupMocks := func(t *testing.T, args args) mockSet {
		ctrl := gomock.NewController(t)
		ms := mockSet{NewMockGSSAPI(ctrl), NewMockOperations(ctrl)}
		gomock.InOrder(append(expectRounds(t, ms.gssapi, args.answers),
			ms.gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode),
			ms.gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptProtectionLevel),
			ms.gssapi.EXPECT().Encode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Encode),
			ms.gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode),
			ms.operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
				Return(nil, ErrHostUnreachable),
			ms.gssapi.EXPECT().Encode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Encode),
		)...)
		return ms
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := setupMocks(t, tt.args)
				svc := &SOCKS5{auth: byGSSAPI(ms.gssapi), connect: ms.operations.Connect}
				command := commandTo(connect, localPeer)

				s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
				s.run(clientRounds(tt.args.answers))
				s.run(gssLogin.with(command, failed(command, hostUnreachable))[2:]) // level and command
				s.expectOneError(ErrHostUnreachable)
			})
		})
	}
}

// After complete=true AcceptContext is not called again, also if the client sends a further authentication message.
// Reason: RFC 1961, 3.6. The context is established, and the implementation does not expect another token for it.
func TestGSSAuth_noCallAfterComplete(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		gssapi, answers := NewMockGSSAPI(ctrl), []contextAnswer{{complete: true}}
		gomock.InOrder(expectRounds(t, gssapi, answers)...)
		gssapi.EXPECT().AcceptContext(gomock.Any()).MaxTimes(1).DoAndReturn(func([]byte) (bool, []byte, error) {
			t.Error("AcceptContext was called again")
			return false, nil, errors.New("refused by the test")
		})
		// What the implementation is asked instead does not matter here.
		gssapi.EXPECT().Decode(gomock.Any()).MaxTimes(1).DoAndReturn(maskGSSAPI{}.Decode)
		svc := &SOCKS5{auth: byGSSAPI(gssapi), connect: uncalled(t).Connect}

		s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
		s.run(clientRounds(answers))
		s.sendRest(gssMessage(gssAuthentication, clientToken(len(answers))))
		s.expectReturn()
	})
}

// A client that sends the message about the protection level before AcceptContext has returned complete=true is not let
// in: the session ends with exactly one error in onError, no other method of GSSAPI and no Connect is called. Whether
// the last answer had a token does not matter.
// Reason: a client that is not authenticated gets no access.
func TestGSSAuth_noAccessBeforeComplete(t *testing.T) {
	t.Parallel()

	type args struct {
		answers []contextAnswer
	}
	type mockSet struct {
		gssapi     *MockGSSAPI
		operations *MockOperations
	}
	tests := map[string]struct {
		args args
	}{
		"no round":        {args{nil}},
		"token":           {args{[]contextAnswer{unfinishedToken}}},
		"nil":             {args{[]contextAnswer{unfinishedNil}}},
		"empty token":     {args{[]contextAnswer{unfinishedEmpty}}},
		"token, then nil": {args{[]contextAnswer{unfinishedToken, unfinishedNil}}},
		"nil, then token": {args{[]contextAnswer{unfinishedNil, unfinishedToken}}},
	}
	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockGSSAPI(gomock.NewController(t)), uncalled(t)}
		gomock.InOrder(expectRounds(t, ms.gssapi, args.answers)...)
		expectNoFurtherCall(t, ms.gssapi)
		return ms
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := setupMocks(t, tt.args)
				svc := &SOCKS5{auth: byGSSAPI(ms.gssapi), connect: ms.operations.Connect, listen: ms.operations.Listen}

				s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
				s.run(clientRounds(tt.args.answers))
				// The client insists, in case the first message has only ended the authentication.
				s.sendRest(gssLogin.exchanges[2].request, protectionAndCommand())

				errs := s.expectReturn()
				require.Len(t, errs, 1, "calls of onError")
				require.Error(t, errs[0])
			})
		})
	}
}

// If AcceptContext returns an error, in the first round or a later one, the client gets X'01' X'FF' and nothing else,
// the session ends with exactly one error in onError, which matches the returned one, and no command is carried out.
// The other results of this call are ignored, also complete=true.
// Reason: RFC 1961, 3.8. An implementation that reports an error has not authenticated the client, whatever it returns
// with it.
func TestGSSAuth_errorRefusesClient(t *testing.T) {
	t.Parallel()

	type args struct {
		before []contextAnswer
		last   contextAnswer
	}
	type mockSet struct {
		gssapi     *MockGSSAPI
		operations *MockOperations
	}
	errRefused := errors.New("refused by the implementation")

	tests := map[string]struct {
		args args
	}{}
	for beforeName, before := range map[string][]contextAnswer{
		"first round": nil, "after a token": {unfinishedToken}, "after nil": {unfinishedNil},
	} {
		for name, last := range map[string]contextAnswer{
			"not complete, nil":   {err: errRefused},
			"not complete, token": {token: []byte("secret"), err: errRefused},
			"complete, nil":       {complete: true, err: errRefused},
			"complete, token":     {complete: true, token: []byte("secret"), err: errRefused},
		} {
			tests[beforeName+", "+name] = struct{ args args }{args{before, last}}
		}
	}
	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockGSSAPI(gomock.NewController(t)), uncalled(t)}
		gomock.InOrder(expectRounds(t, ms.gssapi, append(slices.Clone(args.before), args.last))...)
		expectNoFurtherCall(t, ms.gssapi)
		return ms
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := setupMocks(t, tt.args)
				svc := &SOCKS5{auth: byGSSAPI(ms.gssapi), connect: ms.operations.Connect, listen: ms.operations.Listen}

				s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
				s.run(clientRounds(tt.args.before))
				token := gssMessage(gssAuthentication, clientToken(len(tt.args.before)))
				require.Equal(t, []byte{1, 0xff}, s.sendRest(token, protectionAndCommand()))
				s.expectOneError(errRefused)
			})
		})
	}
}

// If AcceptContext never returns complete=true, HandshakeTimeout ends the session, although the client keeps sending
// authentication messages and gets its answers: onError gets one error that matches os.ErrDeadlineExceeded, and
// the client connection is closed. The limit counts from the start of Handle, a further round does not extend it.
// Reason: the number of rounds has no limit of its own, so a client could hold the session forever.
func TestGSSAuth_handshakeTimeoutCoversAllRounds(t *testing.T) {
	t.Parallel()

	type args struct {
		answer contextAnswer // to every token
	}
	type mockSet struct {
		gssapi *MockGSSAPI
	}
	const rounds, pause = 8, 4 * time.Second // the last round is 2 s before the limit

	tests := map[string]struct {
		args args
	}{
		"token": {args{unfinishedToken}},
		"nil":   {args{unfinishedNil}},
	}
	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockGSSAPI(gomock.NewController(t))}
		ms.gssapi.EXPECT().AcceptContext(gomock.Any()).MinTimes(rounds).
			Return(args.answer.complete, args.answer.token, args.answer.err)
		return ms
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				synctest.Test(t, func(t *testing.T) {
					ms := setupMocks(t, tt.args)
					svc := &SOCKS5{auth: byGSSAPI(ms.gssapi), handshakeTimeout: DefaultHandshakeTimeout}

					left := make(chan struct{})
					t.Cleanup(func() { <-left })
					s := startMemorySession(t, svc.Handle, wrap)
					go func() {
						defer close(left)
						_, _ = s.client.Write(gssLogin.exchanges[0].request)
						_, err := io.CopyN(io.Discard, s.client, int64(len(gssLogin.exchanges[0].reply)))
						for err == nil {
							_, _ = s.client.Write(gssMessage(gssAuthentication, []byte("token")))
							_, err = io.CopyN(io.Discard, s.client,
								int64(len(gssMessage(gssAuthentication, tt.args.answer.token))))
							time.Sleep(pause)
						}
					}()

					expectAfter(t, DefaultHandshakeTimeout, func() { s.expectOneError(os.ErrDeadlineExceeded) })
					require.True(t, s.client.(*memoryConn).other.isClosed(), "the client connection is still open")
				})
			})
		})
	}
}

// Requirements for reading from a client that has authenticated by GSSAPI: how the client divides its data into
// encapsulated messages does not show.
//
// What determines the results: RFC 1961, which the README promises, encapsulates the SOCKS traffic and gives the borders
// of its messages no meaning. So everything is as without GSSAPI, where TCP has no such borders either.
//
// Source of all of them: follows from issue #11.

// gssSession is a session after the GSSAPI negotiation.
type gssSession struct {
	*session             // its client sends and receives data in GSSAPI messages
	raw      *memoryConn // the client's end without GSSAPI
}

func startGSSSession(t *testing.T, serve serveFunc) gssSession {
	t.Helper()
	s := startMemorySession(t, serve, clientKinds[0].wrap)
	s.greetGSS()
	raw := s.client.(*memoryConn)
	s.client = &gssClient{Conn: raw}
	return gssSession{s, raw}
}

// sendMessages sends each part in a message of its own.
func (s gssSession) sendMessages(parts ...[]byte) {
	s.t.Helper()
	_ = s.raw.SetWriteDeadline(time.Now().Add(patience))
	_, err := s.raw.Write(gssLogin.pack(parts...))
	require.NoError(s.t, err, "client write")
}

// A command is understood however it is divided into messages: all of it in one, a message for each byte, any division
// in two, with messages without data in between. This holds for every type of address.
// Reason: the proxy reads the command field by field, and this must not show.
func TestGSSRead_commandInAnyMessages(t *testing.T) {
	t.Parallel()

	type args struct {
		to    address
		parts [][]byte // of the command
	}
	type mockSet struct {
		operations *MockOperations
	}
	tests := map[string]struct {
		args args
	}{}
	for _, to := range []address{address4, address6, addressName} {
		command := commandWith(connect, to.addrType, to.addr)
		add := func(name string, parts ...[]byte) {
			tests[to.name+", "+name] = struct{ args args }{args{to, parts}}
		}
		add("one message", command)
		add("a message for each byte", split(command, 1)...)
		var withEmpty [][]byte
		for _, b := range split(command, 1) {
			withEmpty = append(withEmpty, nil, b)
		}
		add("messages without data", withEmpty...)
		for i := 1; i < len(command); i++ {
			add(fmt.Sprintf("two messages, %d bytes first", i), command[:i], command[i:])
		}
	}
	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockOperations(gomock.NewController(t))}
		ms.operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
			DoAndReturn(func(_ context.Context, addrType int, addr []byte, port int) (net.Conn, error) {
				assert.Equal(t, int(args.to.addrType), addrType)
				assert.Equal(t, args.to.addr, addr)
				assert.Equal(t, 80, port)
				return nil, ErrHostUnreachable
			})
		return ms
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := setupMocks(t, tt.args)
				svc := &SOCKS5{auth: byGSSAPI(maskGSSAPI{}), connect: ms.operations.Connect}

				s := startGSSSession(t, svc.Handle)
				s.sendMessages(tt.args.parts...)
				s.expectReply(hostUnreachable)
			})
		})
	}
}

// Data that the client sends in the same message as its command reaches the other side first, then what it sends later,
// each byte once and in order. This holds for CONNECT and for BIND.
// Reason: a client that sends without waiting for the reply must not lose data. Without GSSAPI it does not.
func TestGSSRead_dataAfterCommandInSameMessage(t *testing.T) {
	t.Parallel()

	type args struct {
		command commandType
		early   int // how many bytes follow the command in its message
	}
	tests := map[string]struct {
		args args
	}{}
	for _, size := range []int{1, 32 << 10, 60_000} {
		tests[fmt.Sprintf("CONNECT, %d bytes", size)] = struct{ args args }{args{connect, size}}
		tests[fmt.Sprintf("BIND, %d bytes", size)] = struct{ args args }{args{bind, size}}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations, remote := reaching(t, tt.args.command, nil)
				svc := &SOCKS5{
					auth:    byGSSAPI(maskGSSAPI{}),
					connect: operations.Connect,
					listen:  operations.Listen,
				}
				early, late := pattern(tt.args.early), []byte("late")

				s := startGSSSession(t, svc.Handle)
				s.sendMessages(append(commandTo(tt.args.command, namedPeer), early...))
				s.expectReply(succeeded)
				if tt.args.command == bind {
					s.expectReply(succeeded)
				}
				require.True(t, bytes.Equal(early, receive(t, remote, len(early))), "the other side got other data")
				require.NoError(t, sendAndEnd(s.client.(endingConn), late))
				expectStream(t, remote, late)
			})
		})
	}
}

// While relaying, a message of the client may carry any amount of data up to the largest token of 65535 bytes. The other
// side gets all of it without a further message having to arrive, each byte once and in order, and after the last
// message the end of the stream. This holds with and without IdleTimeout.
// Reason: the size of the proxy's buffers must not show.
func TestGSSRead_relaysMessagesOfAnySize(t *testing.T) {
	t.Parallel()
	const portion = 32 << 10 // what the proxy relays at once

	type args struct {
		sizes []int
	}
	tests := map[string]struct {
		args args
	}{
		"small":                   {args{[]int{1, 2, 3}}},
		"about one portion":       {args{[]int{portion - 1, portion, portion + 1}}},
		"largest":                 {args{[]int{2*portion - 1, 2*portion - 1, 2*portion - 1}}},
		"largest, empty and more": {args{[]int{2*portion - 1, 0, 1, portion + 1, 0}}},
	}

	for name, tt := range tests {
		for limitName, limit := range map[string]time.Duration{"idle limit": DefaultIdleTimeout, "no idle limit": 0} {
			t.Run(name+", "+limitName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					operations, server := reaching(t, connect, nil)
					svc := &SOCKS5{auth: byGSSAPI(maskGSSAPI{}), connect: operations.Connect, idleTimeout: limit}

					s := startGSSSession(t, svc.Handle)
					s.reach(connect)
					for i, size := range tt.args.sizes {
						data := pattern(size + i)[i:] // each message has other data
						s.sendMessages(data)
						require.True(t, bytes.Equal(data, receive(t, server, size)), "the server got other data")
					}
					require.NoError(t, s.raw.CloseWrite())
					expectStream(t, server, nil)
				})
			})
		}
	}
}

// Requirements for writing to a client that has authenticated by GSSAPI: everything that the other side sends reaches
// the client completely and in order, whatever its size is.
//
// What determines the results: RFC 1961, which the README promises, encapsulates the traffic of a TCP relay, and this
// loses nothing. Its section 5 limits the token of a message to 65535 bytes.
//
// Source of all of them: follows from issue #12.

// The client decodes the messages one after the other and gets exactly the bytes that the other side has sent, in order,
// and then the end of the stream. This holds after CONNECT and BIND, with and without IdleTimeout, and for any amount
// of data. Afterwards the client can still send, and when it has finished too, onError is not called.
// Reason: without GSSAPI it is the same, and the encapsulation must not show.
//
// It also holds if Encode makes the data longer and if the connection to the other side hands over its data in portions
// of any size: no message is larger than its length field can express.
// Reason: protection always adds something. Real mechanisms add less than 100 bytes to a message, the test up to 1 KB.
func TestGSSWrite_clientGetsEverything(t *testing.T) {
	t.Parallel()
	const largest = 1<<16 - 1 // the largest token

	type args struct {
		size  int // of the data
		added int // what Encode puts in front of each portion
	}
	type mockSet struct {
		gssapi *MockGSSAPI
	}
	tests := map[string]struct {
		args args
	}{}
	for _, added := range []int{0, 1, 60, 1 << 10} {
		for _, size := range []int{0, 1, 32 << 10, 32<<10 + 1, largest - added, largest, largest + 1, 200_000, 1 << 20} {
			tests[fmt.Sprintf("%d bytes, %d added", size, added)] = struct{ args args }{args{size, added}}
		}
	}
	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockGSSAPI(gomock.NewController(t))}
		ms.gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptContext)
		ms.gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptProtectionLevel)
		ms.gssapi.EXPECT().Decode(gomock.Any()).MinTimes(1).DoAndReturn(maskGSSAPI{}.Decode)
		ms.gssapi.EXPECT().Encode(gomock.Any()).MinTimes(1).DoAndReturn(func(data []byte) ([]byte, error) {
			return append(make([]byte, args.added), mask(data)...), nil
		})
		return ms
	}

	// how the connection to the other side hands over its data
	servers := map[string]func(t *testing.T) func(*memoryConn) net.Conn{
		"as it is read": func(*testing.T) func(*memoryConn) net.Conn { return nil },
		"all at once": func(t *testing.T) func(*memoryConn) net.Conn {
			return func(conn *memoryConn) net.Conn {
				source := NewMockDirectSource(gomock.NewController(t))
				// io.Copy uses WriteTo only where it can see it.
				source.EXPECT().WriteTo(gomock.Any()).MaxTimes(1).DoAndReturn(func(w io.Writer) (int64, error) {
					data, err := io.ReadAll(conn)
					if err != nil {
						return 0, err
					}
					n, err := w.Write(data)
					if err == nil {
						assert.Equal(t, len(data), n, "what Write has returned")
					}
					return int64(n), err
				})
				return struct { // has no CloseWrite, so the session ends when the client has finished
					net.Conn
					io.WriterTo
				}{conn, source}
			}
		},
	}

	for name, tt := range tests {
		for serverName, server := range servers {
			for relayName, relay := range relayCases {
				t.Run(name+", "+serverName+", "+relayName, func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						ms := setupMocks(t, tt.args)
						operations, remote := reaching(t, relay.command, server(t))
						svc := &SOCKS5{
							auth:        byGSSAPI(ms.gssapi),
							connect:     operations.Connect,
							listen:      operations.Listen,
							idleTimeout: relay.idleTimeout,
						}

						s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
						raw := s.client.(*memoryConn)
						s.greetGSS()
						s.client = &gssClient{Conn: raw, added: tt.args.added}
						s.reach(relay.command)

						data, sent := pattern(tt.args.size), make(chan error, 1)
						go func() { sent <- sendAndEnd(remote, data) }()
						expectStream(t, s.client, data)
						require.NoError(t, <-sent, "send from the other side")

						time.Sleep(time.Second)
						require.NoError(t, sendAndEnd(s.client.(endingConn), []byte("late")), "send from the client")
						expectStream(t, remote, []byte("late"))
						require.Empty(t, s.expectBothClosed(raw, remote), "onError was called")
					})
				})
			}
		}
	}
}

// Requirements for the agreement on the protection level, for the refusal of a client during the GSSAPI negotiation and
// for the failures after it.
//
// The negotiation begins with the reply X'05' X'01' and ends when the client has got the agreed protection level. Until
// then it can end in three ways: it succeeds, the connection or the time is gone and nothing more is sent, or the proxy
// refuses the client. What a refusal is does not depend on its reason:
//   - the client gets the message X'01' X'FF', unencapsulated and in one call of Write, and nothing after it,
//   - Handle returns and has called onError exactly once, with the reason,
//   - there is no access, and no further method of the implementation is called.
//
// Reason: RFC 1961, 3.8, demands this message if the server refuses "for any reason (GSS-API authentication failure or
// otherwise)". Without it the client cannot tell a refusal from a broken connection.
//
// Source of the refusal: chosen by the agents in issue #29, on the basis of RFC 1961. Source of all the others: chosen by
// the agents in issue #37, on the basis of RFC 1961.
//
// "No access" means that neither Options.Connect nor Options.Listen is called.

// gssRefusal is the message of RFC 1961, 3.8, that refuses a client.
var gssRefusal = []byte{1, 0xff}

// When the authentication is complete, the client offers a protection level, and the implementation may agree to
// another one: AcceptProtectionLevel gets the offered level, and the client gets one protection message whose token is
// what Encode has made of the agreed level. Then the session goes on with the command.
// Example: the token of the client decodes to 3 and AcceptProtectionLevel(3) returns 1. The client gets X'01' X'02' with
// Encode of 1.
// Reason: the client has to use the level that the server has agreed to. RFC 1961, section 4, and the documentation of
// AcceptProtectionLevel.
func TestGSSProtection_clientGetsAgreedLevel(t *testing.T) {
	t.Parallel()

	type args struct {
		offered, agreed byte
	}
	type mockSet struct {
		gssapi     *MockGSSAPI
		operations *MockOperations
	}
	tests := map[string]struct {
		args args
	}{
		"3, agreed 1": {args{3, 1}},
		"3, agreed 2": {args{3, 2}},
		"1, agreed 0": {args{1, 0}},
		"1, agreed 2": {args{1, 2}},
		"2, agreed 2": {args{2, 2}},
	}
	setupMocks := func(t *testing.T, args args) mockSet {
		ctrl := gomock.NewController(t)
		ms := mockSet{NewMockGSSAPI(ctrl), NewMockOperations(ctrl)}
		gomock.InOrder(
			ms.gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptContext),
			ms.gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode),
			ms.gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(func(level byte) (byte, error) {
				assert.Equal(t, args.offered, level, "the offered level")
				return args.agreed, nil
			}),
			ms.gssapi.EXPECT().Encode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Encode),
			ms.gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode),
			ms.operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
				Return(nil, ErrHostUnreachable),
			ms.gssapi.EXPECT().Encode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Encode),
		)
		return ms
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := setupMocks(t, tt.args)
				svc := &SOCKS5{auth: byGSSAPI(ms.gssapi), connect: ms.operations.Connect}
				command := commandTo(connect, localPeer)

				s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
				s.run(gssLogin.exchanges[:2])
				s.run([]exchange{
					{
						gssMessage(gssProtection, mask([]byte{tt.args.offered})),
						gssMessage(gssProtection, mask([]byte{tt.args.agreed})),
					},
					{gssLogin.pack(command), gssLogin.pack(failed(command, hostUnreachable))},
				})
				s.expectOneError(ErrHostUnreachable)
			})
		})
	}
}

// A client that sends another message than the expected one is refused: it gets X'01' X'FF' and nothing else, there is no
// access, and the implementation is not called about this message, except by Decode where the message has to be decoded.
// Another message is
//   - during the authentication, in the first round or a later one, one whose version is not 1 or whose type is not 1,
//     such as the protection level too early,
//   - after it one whose version is not 1 or whose type is not 2, or whose token does not decode to exactly one byte.
//
// onError gets one error. It matches errInvalidSubnVersion for a wrong version, errInvalidMessageType for a wrong type and
// errInvalidProtectionLevel for a token that does not decode to one byte.
// Reason: the state of the negotiation is not the one that the client assumes, so nothing may be built on it. A wrong
// version is no exception: the client has agreed to GSSAPI, and RFC 1961, 3.8, makes none.
func TestGSSNegotiation_unexpectedMessageRefusesClient(t *testing.T) {
	t.Parallel()

	type args struct {
		before  []contextAnswer // the rounds that have gone well
		message []byte
		decoded bool // the message is right up to its token
		want    error
	}
	type mockSet struct {
		gssapi     *MockGSSAPI
		operations *MockOperations
	}
	tests := map[string]struct {
		args args
	}{}
	// add adds the message with each wrong type and with each wrong version.
	add := func(stage string, before []contextAnswer, token []byte, right uint8, types ...uint8) {
		for _, messageType := range types {
			tests[fmt.Sprintf("%s, type %d", stage, messageType)] = struct{ args args }{
				args{before, gssMessage(messageType, token), false, errInvalidMessageType}}
		}
		for _, version := range []uint8{0, 2, 5, 255} {
			message := gssMessage(right, token)
			message[0] = version
			tests[fmt.Sprintf("%s, version %d", stage, version)] = struct{ args args }{
				args{before, message, false, errInvalidSubnVersion}}
		}
	}
	complete, level := []contextAnswer{{complete: true}}, mask([]byte{1})
	add("first round", nil, clientToken(0), gssAuthentication, 0, 2, 3, 255)
	add("second round", []contextAnswer{unfinishedToken}, clientToken(1), gssAuthentication, 0, 2, 3, 255)
	add("protection level", complete, level, gssProtection, 0, 1, 3, 255)
	for _, size := range []int{0, 2, 3, 256} {
		message := gssMessage(gssProtection, mask(bytes.Repeat([]byte{1}, size)))
		tests[fmt.Sprintf("protection level, %d bytes", size)] = struct{ args args }{
			args{complete, message, true, errInvalidProtectionLevel}}
	}
	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockGSSAPI(gomock.NewController(t)), uncalled(t)}
		gomock.InOrder(expectRounds(t, ms.gssapi, args.before)...)
		if args.decoded {
			ms.gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode)
		}
		expectNoFurtherCall(t, ms.gssapi)
		return ms
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := setupMocks(t, tt.args)
				svc := &SOCKS5{auth: byGSSAPI(ms.gssapi), connect: ms.operations.Connect, listen: ms.operations.Listen}

				s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
				s.run(clientRounds(tt.args.before))
				// The client insists, in case the message is only ignored.
				require.Equal(t, gssRefusal, s.sendRest(tt.args.message, protectionAndCommand()))
				s.expectOneError(tt.args.want)
			})
		})
	}
}

// If Decode, AcceptProtectionLevel or Encode returns an error while the protection level is agreed on, the client is
// refused, also if the method returns a usable result with the error: it gets X'01' X'FF' and nothing else, onError gets
// one error that matches the returned one, there is no access, and no later method of the implementation is called.
// Example: the client asks for level 1, the implementation demands 2, and AcceptProtectionLevel(1) returns an error.
// Reason: an implementation that reports an error has not agreed to anything. The same holds for an error of
// AcceptContext, see TestGSSAuth_errorRefusesClient.
func TestGSSProtection_errorRefusesClient(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		gssapi     *MockGSSAPI
		operations *MockOperations
	}
	errRefused := errors.New("refused by the implementation")
	// until returns mocks whose implementation works up to the calls that fail adds.
	until := func(t *testing.T, fail func(gssapi *MockGSSAPI) []any) mockSet {
		ms := mockSet{NewMockGSSAPI(gomock.NewController(t)), uncalled(t)}
		calls := []any{ms.gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptContext)}
		gomock.InOrder(append(calls, fail(ms.gssapi)...)...)
		expectNoFurtherCall(t, ms.gssapi)
		return ms
	}

	tests := map[string]struct {
		setupMocks func(t *testing.T, usable bool) mockSet
	}{
		"Decode": {func(t *testing.T, usable bool) mockSet {
			return until(t, func(gssapi *MockGSSAPI) []any {
				var level []byte
				if usable {
					level = []byte{1}
				}
				return []any{gssapi.EXPECT().Decode(gomock.Any()).Return(level, errRefused)}
			})
		}},
		"AcceptProtectionLevel": {func(t *testing.T, usable bool) mockSet {
			return until(t, func(gssapi *MockGSSAPI) []any {
				var level byte
				if usable {
					level = 1
				}
				return []any{
					gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode),
					gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).Return(level, errRefused),
				}
			})
		}},
		"Encode": {func(t *testing.T, usable bool) mockSet {
			return until(t, func(gssapi *MockGSSAPI) []any {
				var token []byte
				if usable {
					token = mask([]byte{1})
				}
				return []any{
					gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode),
					gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptProtectionLevel),
					gssapi.EXPECT().Encode(gomock.Any()).Return(token, errRefused),
				}
			})
		}},
	}

	for name, tt := range tests {
		for resultName, usable := range map[string]bool{"no result": false, "usable result": true} {
			t.Run(name+", "+resultName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					ms := tt.setupMocks(t, usable)
					svc := &SOCKS5{auth: byGSSAPI(ms.gssapi), connect: ms.operations.Connect, listen: ms.operations.Listen}

					s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
					s.run(gssLogin.exchanges[:2])
					require.Equal(t, gssRefusal, s.sendRest(protectionAndCommand()))
					s.expectOneError(errRefused)
				})
			})
		}
	}
}

// gssStage is the reply of the negotiation that a test is about.
type gssStage struct {
	before   []contextAnswer // the rounds before it
	complete bool            // it is the reply to an authentication token and completes the authentication
	level    bool            // it is the reply to the protection level
}

// gssStages are all the replies of the negotiation.
var gssStages = map[string]gssStage{
	"authentication that goes on":     {},
	"authentication that is complete": {complete: true},
	"second round that goes on":       {before: []contextAnswer{unfinishedToken}},
	"protection level":                {before: []contextAnswer{{complete: true}}, level: true},
}

// expectCalls makes the implementation work up to this reply and return the token for it. The order is up to the caller.
func (g gssStage) expectCalls(t *testing.T, gssapi *MockGSSAPI, token []byte) []any {
	t.Helper()
	if g.level {
		return append(expectRounds(t, gssapi, g.before),
			gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode),
			gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptProtectionLevel),
			gssapi.EXPECT().Encode(gomock.Any()).Return(token, nil),
		)
	}
	answer := contextAnswer{complete: g.complete, token: token}
	return expectRounds(t, gssapi, append(slices.Clone(g.before), answer))
}

// request is the message of the client that gets this reply.
func (g gssStage) request() []byte {
	if g.level {
		return gssLogin.exchanges[2].request
	}
	return gssMessage(gssAuthentication, clientToken(len(g.before)))
}

// afterwards are the messages that the client sends next, as if it had got the reply.
func (g gssStage) afterwards() []byte {
	switch {
	case g.level:
		return gssLogin.pack(commandTo(connect, localPeer))
	case g.complete:
		return protectionAndCommand()
	default:
		return slices.Concat(gssMessage(gssAuthentication, clientToken(len(g.before)+1)), protectionAndCommand())
	}
}

// If a reply of the negotiation cannot be sent because Write of the client connection fails, the client is not let in:
// Handle returns, onError gets one error that matches the one of Write, there is no access, and the implementation is not
// called again. Nothing more is written, also no refusal X'01' X'FF'. This holds for the reply to an authentication token,
// whether the authentication is complete or not, and to the protection level, and also if Write has taken a part of it.
// Reason: the client has not got what it needs for its next step. The connection is broken, and after a part of the reply
// the client would take the refusal for the rest of it.
//
// The client is a mock that never waits.
func TestGSSNegotiation_failedWriteEndsSession(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		conn       *MockConn
		gssapi     *MockGSSAPI
		operations *MockOperations
	}
	errWrite := errors.New("write failed in the test")
	setupMocks := func(t *testing.T, stage gssStage, written int) mockSet {
		ctrl := gomock.NewController(t)
		ms := mockSet{NewMockConn(ctrl), NewMockGSSAPI(ctrl), uncalled(t)}
		gomock.InOrder(stage.expectCalls(t, ms.gssapi, []byte("token"))...)
		expectNoFurtherCall(t, ms.gssapi)

		rounds := clientRounds(stage.before)
		expectData(ms.conn, slices.Concat(requests(rounds), stage.request(), stage.afterwards()))
		taken := func(p []byte) (int, error) { return len(p), nil }
		gomock.InOrder(
			ms.conn.EXPECT().Write(gomock.Any()).Times(len(rounds)).DoAndReturn(taken),
			ms.conn.EXPECT().Write(gomock.Any()).Return(written, errWrite),
			ms.conn.EXPECT().Write(gomock.Any()).MaxTimes(1).DoAndReturn(func(p []byte) (int, error) {
				t.Errorf("a further Write of %x after the failed one", p)
				return 0, errWrite
			}),
		)
		ms.conn.EXPECT().Close().MaxTimes(1)
		return ms
	}

	for name, stage := range gssStages {
		for writtenName, written := range map[string]int{"nothing written": 0, "a part written": 3} {
			t.Run(name+", "+writtenName, func(t *testing.T) {
				t.Parallel()
				ms := setupMocks(t, stage, written)
				svc := &SOCKS5{auth: byGSSAPI(ms.gssapi), connect: ms.operations.Connect, listen: ms.operations.Listen}

				var errs []error
				svc.Handle(ms.conn, func(err error) { errs = append(errs, err) })
				require.Len(t, errs, 1, "calls of onError")
				require.ErrorIs(t, errs[0], errWrite)
			})
		}
	}
}

// A token of the implementation that has more than 65535 bytes cannot be sent in the negotiation, and the client is
// refused: it gets X'01' X'FF' and nothing of the token, onError gets one error that matches errInvalidTokenSize, there is
// no access, and the implementation is not called again. This holds for the reply to an authentication token, whether
// the authentication is complete or not, and to the protection level. A token of up to 65535 bytes is sent.
// Reason: the length field cannot express more, so the client would take the rest for other messages. Without the token
// it cannot go on.
func TestGSSNegotiation_largestToken(t *testing.T) {
	t.Parallel()

	type args struct {
		size int // of the token
	}
	// sent checks that the client gets the message. What it does then does not matter here.
	sent := func(t *testing.T, s *session, stage gssStage, args args) {
		messageType := gssAuthentication
		if stage.level {
			messageType = gssProtection
		}
		s.run([]exchange{{stage.request(), gssMessage(messageType, pattern(args.size))}})
		_ = s.client.Close()
		s.expectReturn()
	}
	refused := func(t *testing.T, s *session, stage gssStage, _ args) {
		require.Equal(t, gssRefusal, s.sendRest(stage.request(), stage.afterwards()))
		s.expectOneError(errInvalidTokenSize)
	}
	tests := map[string]struct {
		args  args
		check func(t *testing.T, s *session, stage gssStage, args args)
	}{
		"65534 bytes":  {args{1<<16 - 2}, sent},
		"65535 bytes":  {args{1<<16 - 1}, sent},
		"65536 bytes":  {args{1 << 16}, refused},
		"65537 bytes":  {args{1<<16 + 1}, refused},
		"200000 bytes": {args{200_000}, refused},
	}

	for name, tt := range tests {
		for stageName, stage := range gssStages {
			t.Run(stageName+", "+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					gssapi, operations := NewMockGSSAPI(gomock.NewController(t)), uncalled(t)
					gomock.InOrder(stage.expectCalls(t, gssapi, pattern(tt.args.size))...)
					expectNoFurtherCall(t, gssapi)
					svc := &SOCKS5{auth: byGSSAPI(gssapi), connect: operations.Connect, listen: operations.Listen}

					s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
					s.run(clientRounds(stage.before))
					tt.check(t, s, stage, tt.args)
				})
			})
		}
	}
}

// The refusal is one call of Write with exactly X'01' X'FF', whatever the reason is, and no other Write follows. If this
// Write fails, it is not repeated, and onError still gets one error, the reason of the refusal and not the error of Write.
// Reason: some clients expect the whole message in one read. The owner of the server needs to know why the client was
// refused, the lost message matters only to the client.
//
// The client is a mock that never waits.
func TestGSSNegotiation_refusalIsWrittenOnce(t *testing.T) {
	t.Parallel()

	type args struct {
		before  []contextAnswer // the rounds that have gone well
		message []byte          // of the client after them, nil if it is refused without any
		want    error
	}
	type mockSet struct {
		conn       *MockConn
		auth       *MockAuthFunctions
		operations *MockOperations
	}
	errRefused, errWrite := errors.New("refused by the implementation"), errors.New("write failed in the test")
	complete, level, tooLong := []contextAnswer{{complete: true}}, gssLogin.exchanges[2].request, pattern(1<<16)
	decodes := func(gssapi *MockGSSAPI) { gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode) }
	accepts := func(gssapi *MockGSSAPI) {
		decodes(gssapi)
		gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptProtectionLevel)
	}

	tests := map[string]struct {
		args args
		// work makes the implementation do what the message leads to. It is nil if there is no implementation.
		work func(gssapi *MockGSSAPI)
	}{
		"no implementation": {args{nil, nil, errRefused}, nil},
		"authentication, wrong type": {
			args{nil, gssMessage(gssProtection, clientToken(0)), errInvalidMessageType}, func(*MockGSSAPI) {}},
		"authentication, wrong version": {
			args{nil, append([]byte{5}, gssMessage(gssAuthentication, clientToken(0))[1:]...), errInvalidSubnVersion},
			func(*MockGSSAPI) {}},
		"authentication, error of AcceptContext": {
			args{nil, gssMessage(gssAuthentication, clientToken(0)), errRefused}, func(gssapi *MockGSSAPI) {
				gssapi.EXPECT().AcceptContext(gomock.Any()).Return(false, nil, errRefused)
			}},
		"authentication, token too long": {
			args{nil, gssMessage(gssAuthentication, clientToken(0)), errInvalidTokenSize}, func(gssapi *MockGSSAPI) {
				gssapi.EXPECT().AcceptContext(gomock.Any()).Return(true, tooLong, nil)
			}},
		"protection level, wrong type": {
			args{complete, gssMessage(gssAuthentication, clientToken(1)), errInvalidMessageType}, func(*MockGSSAPI) {}},
		"protection level, wrong version": {
			args{complete, append([]byte{5}, level[1:]...), errInvalidSubnVersion}, func(*MockGSSAPI) {}},
		"protection level, two bytes": {
			args{complete, gssMessage(gssProtection, mask([]byte{1, 1})), errInvalidProtectionLevel}, decodes},
		"protection level, error of Decode": {args{complete, level, errRefused}, func(gssapi *MockGSSAPI) {
			gssapi.EXPECT().Decode(gomock.Any()).Return(nil, errRefused)
		}},
		"protection level, error of AcceptProtectionLevel": {args{complete, level, errRefused}, func(gssapi *MockGSSAPI) {
			decodes(gssapi)
			gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).Return(byte(0), errRefused)
		}},
		"protection level, error of Encode": {args{complete, level, errRefused}, func(gssapi *MockGSSAPI) {
			accepts(gssapi)
			gssapi.EXPECT().Encode(gomock.Any()).Return(nil, errRefused)
		}},
		"protection level, token too long": {args{complete, level, errInvalidTokenSize}, func(gssapi *MockGSSAPI) {
			accepts(gssapi)
			gssapi.EXPECT().Encode(gomock.Any()).Return(tooLong, nil)
		}},
	}
	// failure is the error of the Write with the refusal, or nil.
	setupMocks := func(t *testing.T, args args, work func(*MockGSSAPI), failure error) mockSet {
		ctrl := gomock.NewController(t)
		ms, gssapi := mockSet{NewMockConn(ctrl), NewMockAuthFunctions(ctrl), uncalled(t)}, NewMockGSSAPI(ctrl)
		if work == nil {
			ms.auth.EXPECT().GSSAPI().Return(nil, errRefused)
		} else {
			ms.auth.EXPECT().GSSAPI().Return(gssapi, nil)
			expectRounds(t, gssapi, args.before)
			work(gssapi)
		}
		expectNoFurtherCall(t, gssapi)

		rounds := clientRounds(args.before)
		// The client sends more, in case the session goes on.
		expectData(ms.conn, slices.Concat(requests(rounds), args.message, protectionAndCommand()))
		client := NewMockConn(ctrl) // what takes the messages
		client.EXPECT().Write(gomock.Not(gssRefusal)).MinTimes(1).
			DoAndReturn(func(p []byte) (int, error) { return len(p), nil })
		client.EXPECT().Write(gssRefusal).DoAndReturn(func(p []byte) (int, error) {
			if failure != nil {
				return 0, failure
			}
			return len(p), nil
		})
		expectWrites(t, ms.conn, client, append(replies(rounds), gssRefusal)...)
		ms.conn.EXPECT().Close().MaxTimes(1)
		return ms
	}

	for name, tt := range tests {
		for failureName, failure := range map[string]error{"taken": nil, "Write fails": errWrite} {
			t.Run(name+", "+failureName, func(t *testing.T) {
				t.Parallel()
				ms := setupMocks(t, tt.args, tt.work, failure)
				svc := &SOCKS5{
					auth:    map[authMethod]authHandler{typeGSSAPI: &gssapiAuth{gssapi: ms.auth.GSSAPI}},
					connect: ms.operations.Connect,
					listen:  ms.operations.Listen,
				}

				var errs []error
				svc.Handle(ms.conn, func(err error) { errs = append(errs, err) })
				require.Len(t, errs, 1, "calls of onError")
				require.ErrorIs(t, errs[0], tt.args.want)
				require.NotErrorIs(t, errs[0], errWrite)
			})
		}
	}
}

// If the client leaves during the negotiation, between two messages or inside one, or reading from it fails in another
// way, nothing more is written, also no refusal X'01' X'FF'. There is no access, and onError gets one error, the one of
// reading: io.EOF between two messages, io.ErrUnexpectedEOF inside one, otherwise the failure itself.
// Reason: the proxy has not refused anybody.
//
// The client is a mock that never waits.
func TestGSSNegotiation_noRefusalIfClientLeaves(t *testing.T) {
	t.Parallel()

	type args struct {
		before []contextAnswer // the rounds that have gone well
		sent   []byte          // the part of the next message that still comes
		end    error           // what Read returns then
		want   error
	}
	type mockSet struct {
		conn       *MockConn
		gssapi     *MockGSSAPI
		operations *MockOperations
	}
	errRead := errors.New("read failed in the test")
	tests := map[string]struct {
		args args
	}{}
	for stage, next := range map[string]args{
		"first round":      {sent: gssMessage(gssAuthentication, clientToken(0))},
		"second round":     {before: []contextAnswer{unfinishedToken}, sent: gssMessage(gssAuthentication, clientToken(1))},
		"protection level": {before: []contextAnswer{{complete: true}}, sent: gssLogin.exchanges[2].request},
	} {
		for _, size := range []int{0, 1, 4, len(next.sent) - 1} { // the head has 4 bytes
			name, sent, want := fmt.Sprintf("%s, %d bytes, ", stage, size), next.sent[:size], io.ErrUnexpectedEOF
			if size == 0 {
				want = io.EOF
			}
			tests[name+"end"] = struct{ args args }{args{next.before, sent, io.EOF, want}}
			tests[name+"failure"] = struct{ args args }{args{next.before, sent, errRead, errRead}}
		}
	}
	setupMocks := func(t *testing.T, args args) mockSet {
		ctrl := gomock.NewController(t)
		ms := mockSet{NewMockConn(ctrl), NewMockGSSAPI(ctrl), uncalled(t)}
		gomock.InOrder(expectRounds(t, ms.gssapi, args.before)...)
		expectNoFurtherCall(t, ms.gssapi)

		rounds := clientRounds(args.before)
		stream := io.MultiReader(bytes.NewReader(append(requests(rounds), args.sent...)), iotest.ErrReader(args.end))
		ms.conn.EXPECT().Read(gomock.Any()).MinTimes(1).DoAndReturn(stream.Read)
		expectWrites(t, ms.conn, io.Discard, replies(rounds)...)
		ms.conn.EXPECT().Close().MaxTimes(1)
		return ms
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := setupMocks(t, tt.args)
			svc := &SOCKS5{auth: byGSSAPI(ms.gssapi), connect: ms.operations.Connect, listen: ms.operations.Listen}

			var errs []error
			svc.Handle(ms.conn, func(err error) { errs = append(errs, err) })
			require.Len(t, errs, 1, "calls of onError")
			require.ErrorIs(t, errs[0], tt.args.want)
		})
	}
}

// If HandshakeTimeout expires or the context of HandleContext ends during the negotiation, the client connection is
// closed at once without a further message, also without the refusal X'01' X'FF'. It does not matter whether the proxy
// waits for a message of the client or for the implementation, also if the implementation returns an error afterwards.
// onError gets one error, which matches os.ErrDeadlineExceeded or the error of the context, and there is no access.
// Reason: HandleContext promises it for its context, and the limit ends every other phase before the command in
// the same way, see TestHandshakeTimeout_disconnectsClientWithoutCommand. The proxy has not judged the client.
func TestGSSNegotiation_noRefusalIfSessionIsStopped(t *testing.T) {
	t.Parallel()

	type args struct {
		before  []contextAnswer // the rounds that have gone well
		message []byte          // what the client still sends
	}
	type mockSet struct {
		gssapi     *MockGSSAPI
		operations *MockOperations
	}
	complete := []contextAnswer{{complete: true}}
	errRefused := errors.New("refused by the implementation")

	tests := map[string]struct {
		args args
		// work makes the implementation do what the message leads to. Its last method waits until over is closed.
		work func(gssapi *MockGSSAPI, over <-chan struct{})
	}{
		"first round":             {args: args{nil, nil}},
		"inside the first round":  {args: args{nil, gssMessage(gssAuthentication, clientToken(0))[:4]}},
		"second round":            {args: args{[]contextAnswer{unfinishedToken}, nil}},
		"protection level":        {args: args{complete, nil}},
		"inside protection level": {args: args{complete, gssLogin.exchanges[2].request[:4]}},
		"AcceptContext runs": {
			args: args{nil, gssMessage(gssAuthentication, clientToken(0))},
			work: func(gssapi *MockGSSAPI, over <-chan struct{}) {
				gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(func([]byte) (bool, []byte, error) {
					<-over
					return false, nil, errRefused
				})
			},
		},
		"AcceptProtectionLevel runs": {
			args: args{complete, gssLogin.exchanges[2].request},
			work: func(gssapi *MockGSSAPI, over <-chan struct{}) {
				gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode)
				gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(func(byte) (byte, error) {
					<-over
					return 0, errRefused
				})
			},
		},
	}
	setupMocks := func(t *testing.T, args args, work func(*MockGSSAPI, <-chan struct{}), over <-chan struct{}) mockSet {
		ms := mockSet{NewMockGSSAPI(gomock.NewController(t)), uncalled(t)}
		gomock.InOrder(expectRounds(t, ms.gssapi, args.before)...)
		if work != nil {
			work(ms.gssapi, over)
		}
		expectNoFurtherCall(t, ms.gssapi)
		return ms
	}
	stops := map[string]struct {
		after time.Duration // how long the session runs
		want  error
	}{
		"HandshakeTimeout": {DefaultHandshakeTimeout, os.ErrDeadlineExceeded},
		"end of context":   {time.Second, context.Canceled},
	}

	for name, tt := range tests {
		for stopName, stop := range stops {
			t.Run(name+", "+stopName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					over := make(chan struct{})
					release := sync.OnceFunc(func() { close(over) })
					defer release() // also if the test has failed
					ms := setupMocks(t, tt.args, tt.work, over)
					svc := &SOCKS5{
						auth:             byGSSAPI(ms.gssapi),
						connect:          ms.operations.Connect,
						listen:           ms.operations.Listen,
						handshakeTimeout: DefaultHandshakeTimeout,
					}
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					if errors.Is(stop.want, context.Canceled) {
						time.AfterFunc(stop.after, cancel)
					}

					s := startMemorySession(t, with(ctx, svc), clientKinds[0].wrap)
					s.run(clientRounds(tt.args.before))
					if tt.args.message != nil {
						s.send(tt.args.message...)
					}
					// The client reads all the time, so nothing that the proxy sends can be lost.
					rest := make(chan []byte, 1)
					_ = s.client.SetReadDeadline(time.Time{})
					go func() {
						got, _ := io.ReadAll(s.client)
						rest <- got
					}()

					expectAfter(t, stop.after, func() { s.expectOneError(stop.want) })
					require.True(t, s.client.(*memoryConn).other.isClosed(), "the client connection is still open")
					release()
					require.Empty(t, <-rest, "the client got a further message")
				})
			})
		}
	}
}

// If Decode returns an error for the message with the command, the command is not carried out: there is no access and no
// reply, Handle returns, and onError gets one error that matches the returned one. This also holds if Decode returns
// a usable result with the error.
// Reason: nothing that the protection refuses may be used.
func TestGSSCommand_undecodableIsNotCarriedOut(t *testing.T) {
	t.Parallel()

	type args struct {
		command commandType
		usable  bool
	}
	type mockSet struct {
		gssapi     *MockGSSAPI
		operations *MockOperations
	}
	errRefused := errors.New("refused by the implementation")
	tests := map[string]struct {
		args args
	}{
		"CONNECT, no result":     {args{connect, false}},
		"CONNECT, usable result": {args{connect, true}},
		"BIND, no result":        {args{bind, false}},
		"BIND, usable result":    {args{bind, true}},
	}
	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockGSSAPI(gomock.NewController(t)), uncalled(t)}
		var decoded []byte
		if args.usable {
			decoded = commandTo(args.command, localPeer)
		}
		gomock.InOrder(
			ms.gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptContext),
			ms.gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode),
			ms.gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptProtectionLevel),
			ms.gssapi.EXPECT().Encode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Encode),
			ms.gssapi.EXPECT().Decode(gomock.Any()).Return(decoded, errRefused),
		)
		// The client may send more, and a reply would need Encode.
		ms.gssapi.EXPECT().Decode(gomock.Any()).MaxTimes(1).DoAndReturn(maskGSSAPI{}.Decode)
		ms.gssapi.EXPECT().Encode(gomock.Any()).MaxTimes(1).DoAndReturn(maskGSSAPI{}.Encode)
		return ms
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := setupMocks(t, tt.args)
				svc := &SOCKS5{auth: byGSSAPI(ms.gssapi), connect: ms.operations.Connect, listen: ms.operations.Listen}
				command := gssLogin.pack(commandTo(tt.args.command, localPeer))

				s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
				s.run(gssLogin.exchanges)
				// The client insists, in case only the first message is ignored.
				require.Empty(t, s.sendRest(command, command), "the client got a reply")
				s.expectOneError(errRefused)
			})
		})
	}
}

// If Encode returns an error for the success reply to CONNECT or for the first reply to BIND, the client gets nothing of
// it, also if Encode returns a usable result with the error. The connection to the remote server or the listener of BIND
// is closed, Handle returns, and onError gets one error that matches the returned one.
// Reason: nothing may be sent unprotected, and without the reply nobody can use what was opened.
func TestGSSCommand_replyThatCannotBeEncoded(t *testing.T) {
	t.Parallel()

	type args struct {
		usable bool
	}
	type mockSet struct {
		operations *MockOperations
		closed     func() bool // what was opened is closed
	}
	errRefused := errors.New("refused by the implementation")
	commands := map[string]struct {
		command    commandType
		setupMocks func(t *testing.T) mockSet
	}{
		"CONNECT": {connect, func(t *testing.T) mockSet {
			operations, remote := reaching(t, connect, nil)
			return mockSet{operations, remote.other.isClosed}
		}},
		"BIND": {bind, func(t *testing.T) mockSet {
			operations, listener := listening(t)
			return mockSet{operations, func() bool { return isClosed(listener.closed) }}
		}},
	}
	// The third call of Encode is not expected, but it is not promised that there is none, such as for another reply.
	newGSSAPI := func(t *testing.T, args args) *MockGSSAPI {
		gssapi := NewMockGSSAPI(gomock.NewController(t))
		refuse := func(data []byte) ([]byte, error) {
			if args.usable {
				return mask(data), errRefused
			}
			return nil, errRefused
		}
		gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptContext)
		gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptProtectionLevel)
		gssapi.EXPECT().Decode(gomock.Any()).Times(2).DoAndReturn(maskGSSAPI{}.Decode) // level and command
		gomock.InOrder(
			gssapi.EXPECT().Encode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Encode), // level
			gssapi.EXPECT().Encode(gomock.Any()).DoAndReturn(refuse),
			gssapi.EXPECT().Encode(gomock.Any()).MaxTimes(1).DoAndReturn(refuse),
		)
		return gssapi
	}

	for name, tt := range commands {
		for resultName, args := range map[string]args{"no result": {false}, "usable result": {true}} {
			t.Run(name+", "+resultName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					ms := tt.setupMocks(t)
					svc := &SOCKS5{
						auth:    byGSSAPI(newGSSAPI(t, args)),
						connect: ms.operations.Connect,
						listen:  ms.operations.Listen,
					}

					s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
					s.run(gssLogin.exchanges)
					require.Empty(t, s.sendRest(gssLogin.pack(commandTo(tt.command, namedPeer))), "the client got a reply")
					s.expectOneError(errRefused)
					require.True(t, ms.closed(), "what the command has opened is still open")
				})
			})
		}
	}
}

// If Decode returns an error for a message of the client while the session relays data, or Encode returns one for data of
// the other side, the data before it has arrived, and nothing of this data or of later data does, also if the method
// returns a usable result with the error. Both connections are closed and Handle returns at once, without waiting for
// the other direction or for IdleTimeout. This holds after CONNECT and BIND, with and without IdleTimeout.
// Reason: relaying has failed in one direction, and this ends the session, see TestHalfClose_failureEndsSession.
//
// onError gets exactly one error, which matches the one of the method.
// Reason: an error of these methods is a failure on the side of the client, and the client is not gone, see
// TestRelayFailure_isReportedOnce.
// Source: issue #23, chosen by the agents.
func TestGSSRelay_errorEndsSession(t *testing.T) {
	t.Parallel()

	type args struct {
		fromClient bool // it is Decode that fails, otherwise Encode
		usable     bool
	}
	type mockSet struct {
		gssapi *MockGSSAPI
	}
	errRefused := errors.New("refused by the implementation")
	portions := []string{"before", "refused", "later"}
	tests := map[string]struct {
		args args
	}{
		"Decode, no result":     {args{true, false}},
		"Decode, usable result": {args{true, true}},
		"Encode, no result":     {args{false, false}},
		"Encode, usable result": {args{false, true}},
	}
	// The implementation refuses the second portion, whether it is protected already or not.
	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockGSSAPI(gomock.NewController(t))}
		refusing := func(data []byte) ([]byte, error) {
			res := mask(data)
			if string(data) != portions[1] && string(res) != portions[1] {
				return res, nil
			}
			if !args.usable {
				res = nil
			}
			return res, errRefused
		}
		ms.gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptContext)
		ms.gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptProtectionLevel)
		ms.gssapi.EXPECT().Decode(gomock.Any()).MinTimes(2).DoAndReturn(refusing)
		ms.gssapi.EXPECT().Encode(gomock.Any()).MinTimes(2).DoAndReturn(refusing)
		return ms
	}

	for name, tt := range tests {
		for relayName, relay := range relayCases {
			t.Run(name+", "+relayName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					ms := setupMocks(t, tt.args)
					operations, remote := reaching(t, relay.command, nil)
					svc := &SOCKS5{
						auth:        byGSSAPI(ms.gssapi),
						connect:     operations.Connect,
						listen:      operations.Listen,
						idleTimeout: relay.idleTimeout,
					}

					s := startGSSSession(t, svc.Handle)
					s.reach(relay.command)
					var from, to net.Conn = remote, s.client
					if tt.args.fromClient {
						from, to = s.client, remote
					}
					go func() {
						for _, portion := range portions {
							_, _ = from.Write([]byte(portion)) // fails when the session is over
						}
					}()

					expectAfter(t, 0, func() {
						expectStream(t, to, []byte(portions[0]))
						errs := s.expectBothClosed(s.raw, remote)
						require.Len(t, errs, 1, "calls of onError")
						require.ErrorIs(t, errs[0], errRefused)
					})
				})
			})
		}
	}
}

// Close of the connection that the library encapsulates by GSSAPI closes the connection beneath exactly once and returns
// its result, nil or the error. Nothing is sent before.
// Reason: it is the same connection in another form. GSSAPI has no message for the end.
func TestGSSConn_closesConnectionBeneath(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		raw    *MockConn
		gssapi *MockGSSAPI
	}
	errClose := errors.New("close failed in the test")

	for name, want := range map[string]error{"success": nil, "failure": errClose} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ms := mockSet{NewMockConn(ctrl), NewMockGSSAPI(ctrl)} // neither Write nor Encode is expected
			ms.raw.EXPECT().Close().Return(want)
			conn := &gssConn{raw: ms.raw, gssapi: ms.gssapi}

			require.ErrorIs(t, conn.Close(), want)
		})
	}
}
