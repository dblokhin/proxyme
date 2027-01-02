package proxyme

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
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
// Reason: the session is over, the connection is in the hands of the caller.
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
