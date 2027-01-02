package proxyme

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// with gives HandleContext the form of Handle.
func with(ctx context.Context, socks5 *SOCKS5) serveFunc {
	return func(conn io.ReadWriteCloser, onError func(error)) { socks5.HandleContext(ctx, conn, onError) }
}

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
	tests := []struct {
		name       string
		unbuffered bool
		// reach brings the session to the phase and returns the remote end, if there is one.
		reach          func(s *session) net.Conn
		unreadByClient bool // the client has not read everything that came before the stop
		usesListener   bool
	}{
		{name: "greeting", reach: func(*session) net.Conn { return nil }},
		{name: "authentication", reach: func(s *session) net.Conn {
			s.send(protoVersion, 1, uint8(typeLogin))
			s.receive(2)
			return nil
		}},
		{name: "command", reach: func(s *session) net.Conn {
			s.greet()
			return nil
		}},
		{name: "BIND wait", usesListener: true, reach: func(s *session) net.Conn {
			s.greet()
			s.send(commandTo(bind, localPeer)...)
			s.expectReply(succeeded)
			return nil
		}},
		{name: "reply that the client does not take", unbuffered: true, usesListener: true,
			reach: func(s *session) net.Conn {
				s.greet()
				s.send(commandTo(bind, localPeer)...)
				s.receive(1)
				return nil
			}},
		{name: "relaying after CONNECT", reach: func(s *session) net.Conn {
			s.greet()
			remote := s.relay(connect)
			expectRelayed(s.t, s.client, remote)
			expectRelayed(s.t, remote, s.client)
			return remote
		}},
		{name: "relaying after BIND", usesListener: true, reach: func(s *session) net.Conn {
			s.greet()
			return s.relay(bind)
		}},
		{name: "relaying to a client that does not read", unreadByClient: true, reach: func(s *session) net.Conn {
			s.greet()
			remote := s.relay(connect)
			// Write until nothing passes any more.
			_ = remote.SetWriteDeadline(time.Now().Add(shortLimit))
			_, _ = remote.Write(make([]byte, 64<<20))
			return remote
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				listen, ls := listenOnce(t)
				socks5 := newSOCKS5(t, Options{
					Authenticate: func([]byte, []byte) error { return nil },
					Listen:       listen,
				})
				start := startSession
				if tt.unbuffered {
					start = startUnbufferedSession
				}
				s := start(t, with(ctx, socks5), wrap)
				remote := tt.reach(s)
				cancel()

				s.expectOneError(context.Canceled)
				if !tt.unreadByClient {
					s.expectClosed()
				}
				if remote != nil {
					expectClosed(t, "remote server", remote)
				}
				if tt.usesListener {
					expectListenerClosed(t, ls)
				}
			})
		})
	}
}

// The same promise while the default connect is running. Here the name resolution does not end.
func TestHandleContext_endOfContextStopsDefaultConnect(t *testing.T) {
	started := hangResolver(t)

	for _, kind := range clientKinds {
		t.Run(kind.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := startSession(t, with(ctx, newSOCKS5(t, Options{})), kind.wrap)
			s.greet()
			s.send(connectToDomain(hangingName)...)
			<-started
			cancel()

			s.expectOneError(context.Canceled)
			s.expectClosed()
		})
	}
}

// The same promise if the context ends by its deadline and not by a cancellation.
func TestHandleContext_deadlineOfContextStopsSession(t *testing.T) {
	forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		ctx, cancel := context.WithTimeout(context.Background(), shortLimit)
		defer cancel()
		s := startSession(t, with(ctx, newSOCKS5(t, Options{})), wrap)

		s.expectOneError(context.DeadlineExceeded)
		s.expectClosed()
	})
}

// closeCounter is a connection that counts the calls that it gets.
type closeCounter struct {
	io.ReadWriteCloser
	reads, writes, closes atomic.Int32
}

func (c *closeCounter) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.ReadWriteCloser.Read(p)
}

func (c *closeCounter) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.ReadWriteCloser.Write(p)
}

func (c *closeCounter) Close() error {
	c.closes.Add(1)
	return c.ReadWriteCloser.Close()
}

// If the context has already ended when HandleContext is called, the client connection is closed without reading
// from it and without a reply, and HandleContext returns. onError is called once, with an error that matches ctx.Err().
// Reason: the end of the context has the same effect from the first moment.
// Source: chosen by the agents in issue #6.
func TestHandleContext_endedContextReadsNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var conn *closeCounter
	s := startSession(t, with(ctx, newSOCKS5(t, Options{})), func(c net.Conn) io.ReadWriteCloser {
		conn = &closeCounter{ReadWriteCloser: c}
		return conn
	})
	s.expectOneError(context.Canceled)
	s.expectClosed()
	if reads, writes := conn.reads.Load(), conn.writes.Load(); reads != 0 || writes != 0 {
		t.Errorf("%d reads and %d writes, want none", reads, writes)
	}
}

// If the context ends while Options.Connect is running, HandleContext returns without waiting for it.
// A connection that Connect delivers later is closed.
// Reason: Connect does not get a context, so it cannot be interrupted, but it must neither block the stop nor leak.
// Source: chosen by the agents in issue #6.
func TestHandleContext_doesNotWaitForCustomConnect(t *testing.T) {
	tests := []struct {
		name string
		err  error // of the late Connect
	}{
		{"late connection", nil},
		{"late error", errors.New("refused by the test")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				target := listenLocal(t)
				running, release := make(chan struct{}), make(chan struct{})
				returned := make(chan struct{})
				socks5 := newSOCKS5(t, Options{Connect: func(int, []byte, int) (net.Conn, error) {
					defer close(returned)
					close(running)
					<-release
					if tt.err != nil {
						return nil, tt.err
					}
					return net.Dial("tcp", target.Addr().String())
				}})

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				s := startSession(t, with(ctx, socks5), wrap)
				s.greet()
				s.send(commandTo(connect, target.Addr().(*net.TCPAddr))...)
				<-running
				cancel()

				s.expectOneError(context.Canceled)
				s.expectClosed()

				close(release)
				<-returned
				if tt.err == nil {
					expectClosed(t, "remote server", accept(t, target))
				}
			})
		})
	}
}

// If the context ends after HandleContext has returned, nothing happens to the client connection.
// Reason: the session is over, the connection is in the hands of the caller.
// Source: chosen by the agents in issue #6.
func TestHandleContext_endOfContextAfterReturnHasNoEffect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// UDP ASSOCIATE is not supported, so the session ends right after the reply.
	var conn *closeCounter
	s := startSession(t, with(ctx, newSOCKS5(t, Options{})), func(c net.Conn) io.ReadWriteCloser {
		conn = &closeCounter{ReadWriteCloser: c}
		return conn
	})
	s.greet()
	s.send(commandTo(udpAssoc, localPeer)...)
	s.expectReply(notSupported)
	before := s.expectReturn()
	closes := conn.closes.Load()

	cancel()
	time.Sleep(shortLimit / 4)

	if got := conn.closes.Load(); got != closes {
		t.Errorf("the connection was closed after the return")
	}
	if after := s.expectReturn(); len(after) != len(before) {
		t.Errorf("onError was called after the return: %q", after[len(before):])
	}
}

// Handle works as HandleContext with a context that never ends. Its signature and the fields that Options had before
// the limits stay.
// Reason: the public API stays compatible.
// Source: follows from issue #6.
func TestHandle_isHandleContextWithoutEnd(t *testing.T) {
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

	socks5 := newSOCKS5(t, Options{IdleTimeout: shortLimit})
	for name, serve := range map[string]serveFunc{
		"Handle":        socks5.Handle,
		"HandleContext": with(context.Background(), socks5),
	} {
		t.Run(name, func(t *testing.T) {
			s := startSession(t, serve, clientKinds[0].wrap)
			s.greet()
			remote := s.relay(connect)
			expectRelayed(t, s.client, remote)
			expectRelayed(t, remote, s.client)
			if errs := s.expectReturn(); len(errs) != 1 {
				t.Errorf("onError got %q, want one error for the expired IdleTimeout", errs)
			}
		})
	}
}
