package proxyme

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Each session of these tests runs in a bubble of testing/synctest over connections in memory. So "at once" is measured
// exactly, and time.Sleep only passes time on the fake clock. All tests are meant to be run with -race.

// When the context of HandleContext ends, in whatever phase the session is, the client connection, the remote
// connection and the BIND listener are closed without a further reply, and HandleContext returns. This also holds
// for a client connection that is not a net.Conn.
// Reason: the program must be able to stop a session from outside. A stop must not wait for the client.
// Source: follows from issue #6, that there is no reply was chosen by the agents.
//
// onError is then called once, with an error that matches ctx.Err().
// Reason: the program can tell its own stop from a failure.
// Source: chosen by the agents in issue #6.
func TestHandleContext_endOfContextStopsSession(t *testing.T) {
	t.Parallel()

	type args struct {
		command commandType // the command that the client sends, 0 if it does not come so far
	}
	nobody := func(reach func(s *session)) func(*session, *remoteSide) endingConn {
		return func(s *session, _ *remoteSide) endingConn {
			reach(s)
			return nil
		}
	}
	relaying := func(s *session, remote *remoteSide) endingConn {
		s.greet()
		server := remote.relay(s)
		expectRelayed(s.t, s.client, server)
		expectRelayed(s.t, server, s.client)
		return server
	}

	tests := map[string]struct {
		args args
		// reach brings the session to the phase and returns the remote end, if there is one.
		reach func(s *session, remote *remoteSide) endingConn
	}{
		"greeting": {args{}, nobody(func(*session) {})},
		"authentication": {args{}, nobody(func(s *session) {
			s.send(protoVersion, 1, uint8(typeLogin))
			s.receive(2)
		})},
		"command": {args{}, nobody(func(s *session) { s.greet() })},
		"BIND wait": {args{bind}, nobody(func(s *session) {
			s.greet()
			s.send(commandTo(bind, localPeer)...)
			s.expectReply(succeeded)
		})},
		"reply that the client does not take": {args{bind}, nobody(func(s *session) {
			s.greet()
			s.send(commandTo(bind, localPeer)...)
			s.receive(1)
		})},
		"relaying after CONNECT": {args{connect}, relaying},
		"relaying after BIND":    {args{bind}, relaying},
		"relaying to a client that does not read": {args{connect}, func(s *session, remote *remoteSide) endingConn {
			s.greet()
			server := remote.relay(s)
			go func() { _, _ = server.Write(make([]byte, 1<<20)) }()
			return server
		}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				remote := newRemoteSide(t, tt.args.command)
				svc := &SOCKS5{
					auth: map[authMethod]authHandler{
						typeNoAuth: &noAuth{},
						typeLogin:  &usernameAuth{authenticator: func([]byte, []byte) error { return nil }},
					},
					connect:          remote.operations.Connect,
					listen:           remote.operations.Listen,
					resolve:          remote.operations.Resolve,
					handshakeTimeout: DefaultHandshakeTimeout,
					connectTimeout:   DefaultConnectTimeout,
					bindTimeout:      DefaultBindTimeout,
					idleTimeout:      DefaultIdleTimeout,
				}

				s := startMemorySession(t, with(ctx, svc), wrap)
				server := tt.reach(s, remote)
				time.Sleep(time.Second)
				cancel()

				expectAfter(t, 0, func() {
					s.expectOneError(context.Canceled)
					expectDisconnected(t, "client", s.client.(*memoryConn))
					if server != nil {
						expectDisconnected(t, "remote server", server.(*memoryConn))
					}
					if remote.listener != nil {
						require.True(t, isClosed(remote.listener.closed), "the BIND listener is still open")
					}
				})
			})
		})
	}
}

// The same promise while the default connect is running. Here the name resolution does not end.
//
// The handler comes from New, because New chooses the default connect.
func TestHandleContext_endOfContextStopsDefaultConnect(t *testing.T) {
	t.Parallel()

	forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		endLookups(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		svc, err := New(Options{AllowNoAuth: true})
		require.NoError(t, err)

		s := startMemorySession(t, with(ctx, svc), wrap)
		s.greet()
		s.send(connectToDomain(ownName(t, hangingName))...)
		synctest.Wait()
		require.False(t, isClosed(s.done), "the name resolution has ended, although the name server does not answer")
		cancel()

		expectAfter(t, 0, func() {
			s.expectOneError(context.Canceled)
			expectDisconnected(t, "client", s.client.(*memoryConn))
		})
	})
}

// The same promise if the context ends by its deadline and not by a cancellation.
func TestHandleContext_deadlineOfContextStopsSession(t *testing.T) {
	t.Parallel()
	const limit = 10 * time.Second // shorter than HandshakeTimeout

	forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		defer cancel()
		operations := NewMockOperations(gomock.NewController(t))
		svc := &SOCKS5{
			auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
			connect:          operations.Connect,
			listen:           operations.Listen,
			resolve:          operations.Resolve,
			handshakeTimeout: DefaultHandshakeTimeout,
		}

		s := startMemorySession(t, with(ctx, svc), wrap)
		expectAfter(t, limit, func() {
			s.expectOneError(context.DeadlineExceeded)
			expectDisconnected(t, "client", s.client.(*memoryConn))
		})
	})
}

// If the context has already ended when HandleContext is called, the client connection is closed without reading
// from it and without a reply, and HandleContext returns. onError is called once, with an error that matches ctx.Err().
// Reason: the end of the context has the same effect from the first moment.
// Source: chosen by the agents in issue #6.
func TestHandleContext_endedContextReadsNothing(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		ctrl := gomock.NewController(t)
		operations := NewMockOperations(ctrl)
		conn := NewMockConn(ctrl)
		conn.EXPECT().Close().MinTimes(1).Return(nil) // neither Read nor Write
		svc := &SOCKS5{
			auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
			connect: operations.Connect,
			listen:  operations.Listen,
			resolve: operations.Resolve,
		}

		var errs []error
		svc.HandleContext(ctx, conn, func(err error) { errs = append(errs, err) })
		synctest.Wait() // nothing has been left behind that reads later
		require.Len(t, errs, 1, "calls of onError")
		require.ErrorIs(t, errs[0], context.Canceled)
	})
}

// If the context ends while Options.Connect is running, HandleContext returns without waiting for it.
// A connection that Connect delivers later is closed.
// Reason: Connect does not get a context, so it cannot be interrupted, but it must neither block the stop nor leak.
// Source: chosen by the agents in issue #6.
func TestHandleContext_doesNotWaitForCustomConnect(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err   error // of the late Connect
		check func(t *testing.T, server *memoryConn)
	}{
		"late connection": {nil, func(t *testing.T, server *memoryConn) {
			expectDisconnected(t, "remote server", server)
		}},
		"late error": {errors.New("refused by the test"), func(*testing.T, *memoryConn) {}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				released := make(chan struct{})
				release := sync.OnceFunc(func() { close(released) })
				t.Cleanup(release) // also if a check fails: no goroutine may stay behind in the bubble

				server, proxy := newMemoryConn(t, localPeer, tcpAddr("192.0.2.1", 1081))
				operations := NewMockOperations(gomock.NewController(t))
				operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					DoAndReturn(func(context.Context, int, []byte, int) (net.Conn, error) {
						<-released
						if tt.err != nil {
							return nil, tt.err
						}
						return proxy, nil
					})
				svc := &SOCKS5{
					auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect:          operations.Connect,
					listen:           operations.Listen,
					resolve:          operations.Resolve,
					handshakeTimeout: DefaultHandshakeTimeout,
				}

				s := startMemorySession(t, with(ctx, svc), wrap)
				s.greet()
				s.send(commandTo(connect, localPeer)...)
				synctest.Wait() // Connect is running
				cancel()
				expectAfter(t, 0, func() {
					s.expectOneError(context.Canceled)
					expectDisconnected(t, "client", s.client.(*memoryConn))
				})

				release()
				synctest.Wait()
				tt.check(t, server)
				s.expectOneError(context.Canceled) // still the only one
			})
		})
	}
}

// If the context ends after HandleContext has returned, nothing happens to the client connection.
// Reason: the session is over, and the caller may do with the connection what they want.
// Source: chosen by the agents in issue #6.
func TestHandleContext_endOfContextAfterReturnHasNoEffect(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ctrl := gomock.NewController(t)
		operations := NewMockOperations(ctrl)
		returned := false

		// UDP ASSOCIATE is not supported, so the session ends right after the reply.
		var replies bytes.Buffer
		conn := NewMockConn(ctrl)
		expectData(conn, append([]byte{protoVersion, 1, uint8(typeNoAuth)}, commandTo(udpAssoc, localPeer)...))
		conn.EXPECT().Write(gomock.Any()).MinTimes(1).DoAndReturn(replies.Write)
		conn.EXPECT().Close().MaxTimes(1).DoAndReturn(func() error {
			assert.False(t, returned, "the connection was closed after the return")
			return nil
		})
		svc := &SOCKS5{
			auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
			connect: operations.Connect,
			listen:  operations.Listen,
			resolve: operations.Resolve,
		}

		var errs []error
		svc.HandleContext(ctx, conn, func(err error) { errs = append(errs, err) })
		returned = true
		require.Greater(t, replies.Len(), 3)
		require.Equal(t, uint8(notSupported), replies.Bytes()[3], "status of the reply, after 2 bytes for the greeting")
		before := len(errs)

		cancel()
		time.Sleep(24 * time.Hour)
		synctest.Wait()
		require.Len(t, errs, before, "onError was called after the return")
	})
}

// Handle works as HandleContext with a context that never ends. Its signature and the fields that Options had before
// the limits stay.
// Reason: the public API stays compatible.
// Source: follows from issue #6.
func TestHandle_isHandleContextWithoutEnd(t *testing.T) {
	t.Parallel()

	var (
		_ func(SOCKS5, io.ReadWriteCloser, func(error)) = SOCKS5.Handle

		_ = Options{
			AllowNoAuth:  true,
			Authenticate: func([]byte, []byte) error { return nil },
			GSSAPI:       func() (GSSAPI, error) { return nil, nil },
			Connect:      func(int, []byte, int) (net.Conn, error) { return nil, nil },
			Listen:       func() (net.Listener, error) { return nil, nil },
		}
	)

	tests := map[string]struct {
		serve func(svc *SOCKS5) serveFunc
	}{
		"Handle":        {func(svc *SOCKS5) serveFunc { return svc.Handle }},
		"HandleContext": {func(svc *SOCKS5) serveFunc { return with(context.Background(), svc) }},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				remote := newRemoteSide(t, connect)
				svc := &SOCKS5{
					auth:        map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect:     remote.operations.Connect,
					listen:      remote.operations.Listen,
					resolve:     remote.operations.Resolve,
					idleTimeout: DefaultIdleTimeout,
				}

				s := startMemorySession(t, tt.serve(svc), clientKinds[0].wrap)
				s.greet()
				server := remote.relay(s)
				expectRelayed(t, s.client, server)
				expectRelayed(t, server, s.client)
				expectAfter(t, DefaultIdleTimeout, func() { s.expectOneError(os.ErrDeadlineExceeded) })
			})
		})
	}
}

// If a session fails after CONNECT has connected to the remote server or BIND has accepted its peer, but before
// relaying begins, this connection is closed when Handle returns. The session fails here if the client does not get
// the whole success reply, because it has gone, does not take the reply within HandshakeTimeout or the context ends.
// BIND also fails here if the address of the peer is not a TCP address.
// Reason: nobody else knows this connection, so it would stay open as long as the remote side keeps it.
// Source: issue #10. That it is closed before the return and not at some later time was chosen by the agents.
//
// What the client of BIND is told if the address of the peer cannot be reported is not a promise of this test.
func TestRemoteConnection_closedWhenSessionFailsBeforeRelaying(t *testing.T) {
	t.Parallel()

	type args struct {
		request []byte
		replies int      // successful ones before the reply that fails
		addr    net.Addr // of the remote side
	}
	type mockSet struct {
		operations *MockOperations
		remote     *memoryConn // the remote end of the connection that the command will use
	}
	type test struct {
		args       args
		setupMocks func(t *testing.T, args args) mockSet
		act        func(s *session, stop func()) // makes the session fail after the replies that succeed
		after      time.Duration                 // when the session ends then
		check      func(t *testing.T, gotErr error)
	}

	connects := func(t *testing.T, args args) mockSet {
		remote, proxy := newMemoryConn(t, args.addr, tcpAddr("192.0.2.1", 1081))
		operations := NewMockOperations(gomock.NewController(t))
		operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(proxy, nil)
		return mockSet{operations, remote}
	}
	listens := func(t *testing.T, args args) mockSet {
		operations, listener := listening(t)
		return mockSet{operations, listener.dial(t, args.addr)}
	}
	fails := func(want error) func(t *testing.T, gotErr error) {
		return func(t *testing.T, gotErr error) { require.ErrorIs(t, gotErr, want) }
	}

	bindToAny := bindToIP(net.IPv4zero.To4())
	tests := map[string]test{
		"BIND, address is not a TCP address": {
			args:       args{bindToAny, 1, &net.UnixAddr{Name: "@remote", Net: "unix"}},
			setupMocks: listens,
			act: func(s *session, _ func()) {
				_ = s.client.SetReadDeadline(time.Time{})
				go func() { _, _ = io.Copy(io.Discard, s.client) }() // takes a reply, if there is one
			},
			check: func(t *testing.T, gotErr error) { require.Error(t, gotErr) },
		},
	}
	for name, command := range map[string]test{
		"CONNECT": {args: args{commandTo(connect, localPeer), 0, localPeer}, setupMocks: connects},
		"BIND":    {args: args{bindToAny, 1, localPeer}, setupMocks: listens},
	} {
		tests[name+", client has gone"] = test{command.args, command.setupMocks, func(s *session, _ func()) {
			s.receive(1) // the reply is on its way
			_ = s.client.Close()
		}, 0, fails(io.ErrClosedPipe)}
		tests[name+", client does not take the reply"] = test{command.args, command.setupMocks, func(s *session, _ func()) {
			s.receive(1)
		}, DefaultHandshakeTimeout, fails(os.ErrDeadlineExceeded)}
		tests[name+", context ends during the reply"] = test{command.args, command.setupMocks, func(s *session, stop func()) {
			s.receive(1)
			stop()
		}, 0, fails(context.Canceled)}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				ms := tt.setupMocks(t, tt.args)
				svc := &SOCKS5{
					auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect:          ms.operations.Connect,
					listen:           ms.operations.Listen,
					resolve:          ms.operations.Resolve,
					handshakeTimeout: DefaultHandshakeTimeout,
				}

				closedAtReturn := false
				s := startMemorySession(t, func(conn io.ReadWriteCloser, onError func(error)) {
					svc.HandleContext(ctx, conn, onError)
					closedAtReturn = ms.remote.other.isClosed()
				}, clientKinds[0].wrap)
				s.greet()
				s.send(tt.args.request...)
				for range tt.args.replies {
					s.expectReply(succeeded)
				}
				tt.act(s, stop)

				expectAfter(t, tt.after, func() {
					errs := s.expectReturn()
					require.Len(t, errs, 1, "calls of onError")
					tt.check(t, errs[0])
				})
				require.True(t, closedAtReturn, "the connection to the remote side was still open when Handle returned")
			})
		})
	}
}

// The tests TestClientConnection_* hold the promises about who closes the connection that Handle and HandleContext get:
// they do, and nobody else has to.
// Source of all of them: issue #22, the rule was chosen by the agents.

var errClose = errors.New("close failed in the test")

// watchedConn is the proxy's end of a connection to a client. It counts the calls of Close, which closes the connection
// and returns an error all the same.
type watchedConn struct {
	*memoryConn
	closes atomic.Int32
}

func (c *watchedConn) Close() error {
	c.closes.Add(1)
	_ = c.memoryConn.Close()
	return errClose
}

// endingMocks are what a session of TestClientConnection_closedHoweverSessionEnds gets.
type endingMocks struct {
	operations *MockOperations
	remote     *memoryConn // the end of the server that CONNECT reaches, nil if it reaches none
}

// endingAct brings a session to its end or to the wait for it. stop ends the context.
type endingAct func(t *testing.T, s *session, remote *memoryConn, stop func())

// endingArgs are the parameters of such a session.
type endingArgs struct {
	stopped     bool // the context has ended before the call
	noBind      bool // BIND is not offered
	idleTimeout time.Duration
}

type endingTest struct {
	args       endingArgs
	setupMocks func(t *testing.T) endingMocks
	act        endingAct
	after      time.Duration // when the session ends after act
}

func endsWithoutCommand(t *testing.T) endingMocks { return endingMocks{operations: uncalled(t)} }

func endsAfterRefusedConnect(t *testing.T) endingMocks {
	operations := NewMockOperations(gomock.NewController(t))
	operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil, ErrConnectionRefused)
	return endingMocks{operations: operations}
}

func endsAfterConnect(t *testing.T) endingMocks {
	operations, remote := reaching(t, connect, nil)
	return endingMocks{operations, remote}
}

func endsAfterListen(t *testing.T) endingMocks {
	operations, _ := listening(t)
	return endingMocks{operations: operations}
}

// endingsBeforeCommand are the sessions that end before the command of the client is complete.
func endingsBeforeCommand() map[string]endingTest {
	// sends is a client that sends the last message after the exchanges and takes an answer of the given size.
	sends := func(answer int, last []byte, before ...exchange) endingTest {
		return endingTest{setupMocks: endsWithoutCommand, act: func(_ *testing.T, s *session, _ *memoryConn, _ func()) {
			s.run(before)
			s.send(last...)
			s.receive(answer)
		}}
	}
	// acts is a client that does something else.
	acts := func(after time.Duration, act func(t *testing.T, s *session, stop func())) endingTest {
		return endingTest{
			setupMocks: endsWithoutCommand, after: after,
			act: func(t *testing.T, s *session, _ *memoryConn, stop func()) { act(t, s, stop) },
		}
	}
	stopped := acts(0, func(*testing.T, *session, func()) {})
	stopped.args.stopped = true

	return map[string]endingTest{
		"context has ended before": stopped,
		"client leaves before the greeting": acts(0, func(_ *testing.T, s *session, _ func()) {
			_ = s.client.Close()
		}),
		"client leaves inside the greeting": acts(0, func(_ *testing.T, s *session, _ func()) {
			s.send(protoVersion)
			_ = s.client.Close()
		}),
		"client leaves before the command": acts(0, func(_ *testing.T, s *session, _ func()) {
			s.greet()
			_ = s.client.Close()
		}),
		"reading the command fails": acts(0, func(t *testing.T, s *session, _ func()) {
			s.greet()
			synctest.Wait() // the Read is running
			require.NoError(t, s.client.(*memoryConn).other.SetReadDeadline(time.Now()))
		}),
		"context ends": acts(0, func(_ *testing.T, s *session, stop func()) {
			s.greet()
			stop()
		}),
		"HandshakeTimeout":            acts(DefaultHandshakeTimeout, func(*testing.T, *session, func()) {}),
		"greeting of another version": sends(0, []byte{4, 1, 0}),
		"no acceptable method":        sends(2, []byte{protoVersion, 1, 0x80}),
		"password denied":             sends(2, credentials("user", "wrong"), passwordLogin.exchanges[0]),
		"GSSAPI refused":              sends(2, gssMessage(gssProtection, []byte("token")), gssLogin.exchanges[0]),
		"command of another version":  sends(0, append([]byte{4}, commandTo(connect, localPeer)[1:]...), noLogin.exchanges...),
	}
}

// endingsAfterCommand are the sessions whose command is refused or fails.
func endingsAfterCommand() map[string]endingTest {
	// answered is a client that takes the whole reply, which has the length of the command.
	answered := func(setupMocks func(t *testing.T) endingMocks, command []byte) endingTest {
		return endingTest{setupMocks: setupMocks, act: func(_ *testing.T, s *session, _ *memoryConn, _ func()) {
			s.greet()
			s.send(command...)
			s.receive(len(command))
		}}
	}
	// halfAnswered is a client that takes only the first byte of the reply.
	halfAnswered := func(setupMocks func(t *testing.T) endingMocks, to *net.TCPAddr, after time.Duration,
		then func(s *session)) endingTest {
		return endingTest{
			setupMocks: setupMocks, after: after,
			act: func(_ *testing.T, s *session, _ *memoryConn, _ func()) {
				s.greet()
				s.send(commandTo(connect, to)...)
				s.receive(1)
				then(s)
			},
		}
	}
	// waiting is a client of BIND that has got the first reply.
	waiting := func(after time.Duration, then func(s *session, stop func())) endingTest {
		return endingTest{
			setupMocks: endsAfterListen, after: after,
			act: func(_ *testing.T, s *session, _ *memoryConn, stop func()) {
				s.greet()
				s.send(commandTo(bind, localPeer)...)
				s.expectReply(succeeded)
				then(s, stop)
			},
		}
	}
	notOffered := answered(endsWithoutCommand, commandTo(bind, localPeer))
	notOffered.args.noBind = true
	stays := func(*session) {}

	return map[string]endingTest{
		"unknown address type": {setupMocks: endsWithoutCommand, act: func(_ *testing.T, s *session, _ *memoryConn, _ func()) {
			s.greet()
			s.send(protoVersion, uint8(connect), 0, 9)
			s.expectReply(addressNotSupported)
		}},
		"command not supported": answered(endsWithoutCommand, commandTo(udpAssoc, localPeer)),
		"BIND not offered":      notOffered,
		"CONNECT fails":         answered(endsAfterRefusedConnect, commandTo(connect, localPeer)),
		"BIND fails before the first reply": answered(func(t *testing.T) endingMocks {
			operations := NewMockOperations(gomock.NewController(t))
			operations.EXPECT().Listen().Return(nil, errors.New("refused by the test"))
			return endingMocks{operations: operations}
		}, commandTo(bind, localPeer)),
		"BIND fails after the first reply": waiting(DefaultBindTimeout, func(s *session, _ func()) {
			_ = s.client.SetReadDeadline(time.Time{})
			go func() { _, _ = io.Copy(io.Discard, s.client) }() // takes the second reply
		}),
		"client leaves BIND":    waiting(0, func(s *session, _ func()) { _ = s.client.Close() }),
		"context ends BIND":     waiting(0, func(_ *session, stop func()) { stop() }),
		"client leaves a reply": halfAnswered(endsAfterRefusedConnect, localPeer, 0, func(s *session) { _ = s.client.Close() }),
		"client does not take a reply that reports a failure": halfAnswered(endsAfterRefusedConnect, localPeer,
			limitOfRefusal, stays),
		"client does not take a reply that reports success": halfAnswered(endsAfterConnect, namedPeer,
			DefaultHandshakeTimeout, stays),
	}
}

// endingsOfRelaying are the sessions that have relayed data.
func endingsOfRelaying() map[string]endingTest {
	tests := make(map[string]endingTest)
	for name, limit := range map[string]time.Duration{"idle limit": DefaultIdleTimeout, "no idle limit": 0} {
		add := func(event string, after time.Duration, then endingAct) {
			tests[event+", "+name] = endingTest{
				args: endingArgs{idleTimeout: limit}, setupMocks: endsAfterConnect, after: after,
				act: func(t *testing.T, s *session, remote *memoryConn, stop func()) {
					s.greet()
					s.reach(connect)
					expectRelayed(t, s.client, remote)
					expectRelayed(t, remote, s.client)
					then(t, s, remote, stop)
				},
			}
		}
		add("both sides finish", 0, func(t *testing.T, s *session, remote *memoryConn, _ func()) {
			endFirst(t, s.client.(endingConn), remote)
			require.NoError(t, remote.CloseWrite())
		})
		add("writing to the client fails", 0, func(t *testing.T, s *session, remote *memoryConn, _ func()) {
			stopReading(t, s.client)
			sendUntilClosed(t, remote)
		})
		add("reading from the client fails", 0, func(t *testing.T, s *session, _ *memoryConn, _ func()) {
			synctest.Wait() // the Read is running
			require.NoError(t, s.client.(*memoryConn).other.SetReadDeadline(time.Now()))
		})
		add("server fails", serverFailureLimit, func(t *testing.T, s *session, remote *memoryConn, _ func()) {
			stopReading(t, remote)
			s.send([]byte("upload")...)
		})
		add("context ends", 0, func(_ *testing.T, _ *session, _ *memoryConn, stop func()) { stop() })
		if limit > 0 {
			add("limit expires", limit, func(*testing.T, *session, *memoryConn, func()) {})
		}
	}
	return tests
}

// In whatever way a session ends, the client connection is closed when Handle returns: the client leaves or fails before
// its command is complete, the client is refused, a command fails, a reply cannot be written, relaying ends or fails,
// a limit expires, the context ends. This holds for every kind of connection.
// Reason: one rule instead of a list of cases. Sometimes a Read is left behind that only closing ends, so the rule cannot
// be that the caller closes.
//
// Close is called exactly once, and not after the return. Its error is not reported to onError.
// Reason: many programs close the connection themselves afterwards, and nothing may disturb them.
func TestClientConnection_closedHoweverSessionEnds(t *testing.T) {
	t.Parallel()

	for phase, tests := range map[string]map[string]endingTest{
		"before the command": endingsBeforeCommand(),
		"after the command":  endingsAfterCommand(),
		"relaying":           endingsOfRelaying(),
	} {
		for name, tt := range tests {
			t.Run(phase+", "+name, func(t *testing.T) {
				t.Parallel()
				forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
					ctx, stop := context.WithCancel(t.Context())
					defer stop()
					if tt.args.stopped {
						stop()
					}
					ms := tt.setupMocks(t)
					svc := &SOCKS5{
						auth:             byAnyLogin(maskGSSAPI{}),
						connect:          ms.operations.Connect,
						listen:           ms.operations.Listen,
						resolve:          ms.operations.Resolve,
						handshakeTimeout: DefaultHandshakeTimeout,
						bindTimeout:      DefaultBindTimeout,
						idleTimeout:      tt.args.idleTimeout,
					}
					if tt.args.noBind {
						svc.listen = nil
					}

					var watched *watchedConn
					var atReturn int32 // how often Close had been called when Handle returned
					s := startMemorySession(t, func(conn io.ReadWriteCloser, onError func(error)) {
						svc.HandleContext(ctx, conn, onError)
						atReturn = watched.closes.Load()
					}, func(conn net.Conn) io.ReadWriteCloser {
						watched = &watchedConn{memoryConn: conn.(*memoryConn)}
						return wrap(watched)
					})
					tt.act(t, s, ms.remote, stop)

					expectAfter(t, tt.after, func() {
						for _, err := range s.expectReturn() {
							require.NotErrorIs(t, err, errClose)
						}
					})
					require.Equal(t, int32(1), atReturn, "calls of Close until Handle has returned")
					stop()
					time.Sleep(24 * time.Hour) // nothing is left behind that closes later
					synctest.Wait()
					require.Equal(t, int32(1), watched.closes.Load(), "calls of Close, also after the return")
				})
			})
		}
	}
}

// A client that is refused gets the whole reply, also if it takes the reply slowly but within 10 seconds, and then the end
// of the stream. This is so for a refused login, a refused command, and a CONNECT or BIND that fails.
// Reason: the reply names the reason. RFC 1928 (section 6) demands closing shortly after a reply that reports a failure.
//
// "Gets" means that the whole reply has been handed to the connection before it is closed. This does not guarantee
// the delivery: a client that has sent data which the proxy has not read may lose the reply on a real network.
//
// onError is called once, whatever is refused.
// Reason: closing the connection changes nothing about what is reported, and a refusal that is hidden cannot be found in
// the log.
// Source: owner, issue #43.
func TestClientConnection_refusedClientGetsWholeReply(t *testing.T) {
	t.Parallel()

	type args struct {
		before  []exchange
		request []byte
		reply   []byte
	}
	type mockSet struct {
		operations *MockOperations
	}
	type test struct {
		args       args
		setupMocks func(t *testing.T) mockSet
	}
	nothing := func(t *testing.T) mockSet { return mockSet{uncalled(t)} }
	fails := func(t *testing.T) mockSet {
		operations := NewMockOperations(gomock.NewController(t))
		operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).MaxTimes(1).
			Return(nil, ErrConnectionRefused)
		operations.EXPECT().Listen().MaxTimes(1).Return(nil, errors.New("refused by the test"))
		return mockSet{operations}
	}

	tests := map[string]test{
		"no acceptable method": {args{nil, []byte{5, 1, 0x80}, []byte{5, 0xff}}, nothing},
		"password denied": {
			args{passwordLogin.exchanges[:1], credentials("user", "wrong"), []byte{1, 0xff}}, nothing,
		},
		"GSSAPI refused": {
			args{gssLogin.exchanges[:1], gssMessage(gssProtection, []byte("token")), []byte{1, 0xff}}, nothing,
		},
	}
	for _, l := range allLogins {
		add := func(name string, command []byte, status commandStatus, setupMocks func(t *testing.T) mockSet) {
			tests[name+", "+l.name] = test{
				args{l.exchanges, l.pack(command), l.pack(failed(command, status))}, setupMocks,
			}
		}
		add("command not supported", commandTo(udpAssoc, localPeer), notSupported, nothing)
		add("CONNECT fails", commandTo(connect, localPeer), connectionRefused, fails)
		add("BIND fails", commandTo(bind, localPeer), sockFailure, fails)
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				ms := tt.setupMocks(t)
				svc := &SOCKS5{
					auth:             byAnyLogin(maskGSSAPI{}),
					connect:          ms.operations.Connect,
					listen:           ms.operations.Listen,
					resolve:          ms.operations.Resolve,
					handshakeTimeout: DefaultHandshakeTimeout,
				}

				s := startMemorySession(t, svc.Handle, wrap)
				s.run(tt.args.before)
				s.send(tt.args.request...)
				var got []byte
				for range tt.args.reply { // 14 bytes at most, with GSSAPI
					time.Sleep(500 * time.Millisecond)
					got = append(got, s.receive(1)...)
				}
				require.Equal(t, tt.args.reply, got)
				expectAfter(t, 0, func() {
					expectStream(t, s.client, nil)
					require.Len(t, s.expectReturn(), 1, "calls of onError")
				})
			})
		})
	}
}

// panickingGSSAPI panics when it gets the first token.
type panickingGSSAPI struct {
	maskGSSAPI
	value string
}

func (p panickingGSSAPI) AcceptContext([]byte) (bool, []byte, error) { panic(p.value) }

// If a function of the package user that Handle calls panics, the panic reaches the caller of Handle with its value, and
// the client connection has been closed by then, by one call of Close.
// Reason: a program that recovers must be able to rely on the same rule as after a return.
func TestClientConnection_closedAfterPanic(t *testing.T) {
	t.Parallel()
	const value = "panic of the test"

	type args struct {
		messages [][]byte // of the client
	}
	type mockSet struct {
		auth       *MockAuthFunctions
		operations *MockOperations
		onError    func(error)
	}
	type test struct {
		args       args
		setupMocks func(ms *mockSet)
	}
	greeted := noLogin.exchanges[0].request
	tests := map[string]test{
		"Authenticate": {args{[][]byte{{5, 1, 2}, credentials("user", "pass")}}, func(ms *mockSet) {
			ms.auth.EXPECT().Authenticate(gomock.Any(), gomock.Any()).
				DoAndReturn(func(_, _ []byte) error { panic(value) })
		}},
		"GSSAPI": {args{[][]byte{{5, 1, 1}}}, func(ms *mockSet) {
			ms.auth.EXPECT().GSSAPI().DoAndReturn(func() (GSSAPI, error) { panic(value) })
		}},
		"AcceptContext": {args{[][]byte{{5, 1, 1}, gssLogin.exchanges[1].request}}, func(ms *mockSet) {
			ms.auth.EXPECT().GSSAPI().Return(panickingGSSAPI{value: value}, nil)
		}},
		"Connect": {args{[][]byte{greeted, commandTo(connect, localPeer)}}, func(ms *mockSet) {
			ms.operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
				DoAndReturn(func(context.Context, int, []byte, int) (net.Conn, error) { panic(value) })
		}},
		"Listen": {args{[][]byte{greeted, commandTo(bind, localPeer)}}, func(ms *mockSet) {
			ms.operations.EXPECT().Listen().DoAndReturn(func() (net.Listener, error) { panic(value) })
		}},
		"onError": {args{[][]byte{greeted, commandTo(connect, localPeer)}}, func(ms *mockSet) {
			ms.operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
				Return(nil, ErrConnectionRefused)
			ms.onError = func(error) { panic(value) }
		}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				ctrl := gomock.NewController(t)
				ms := mockSet{auth: NewMockAuthFunctions(ctrl), operations: NewMockOperations(ctrl)}
				tt.setupMocks(&ms)
				svc := &SOCKS5{
					auth: map[authMethod]authHandler{
						typeNoAuth: &noAuth{},
						typeLogin:  &usernameAuth{authenticator: ms.auth.Authenticate},
						typeGSSAPI: &gssapiAuth{gssapi: ms.auth.GSSAPI},
					},
					connect:          ms.operations.Connect,
					listen:           ms.operations.Listen,
					resolve:          ms.operations.Resolve,
					handshakeTimeout: DefaultHandshakeTimeout,
				}

				var (
					watched   *watchedConn
					recovered any
					closes    int32 // calls of Close until the caller has got the panic
				)
				s := startMemorySession(t, func(conn io.ReadWriteCloser, _ func(error)) {
					defer func() {
						recovered = recover()
						closes = watched.closes.Load()
					}()
					svc.Handle(conn, ms.onError)
				}, func(conn net.Conn) io.ReadWriteCloser {
					watched = &watchedConn{memoryConn: conn.(*memoryConn)}
					return wrap(watched)
				})
				go func() { _, _ = io.Copy(io.Discard, s.client) }() // takes the replies
				for _, message := range tt.args.messages {
					s.send(message...)
				}

				expectAfter(t, 0, func() { s.expectReturn() })
				require.Equal(t, value, recovered, "the panic that the caller gets")
				require.Equal(t, int32(1), closes, "calls of Close until then")
			})
		})
	}
}
