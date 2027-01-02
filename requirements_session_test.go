package proxyme

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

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

// If a session fails after CONNECT has connected to the remote server or BIND has accepted its peer, but before
// relaying begins, this connection is closed when Handle returns. The session fails here if the client does not get
// the whole success reply, because it has gone, does not take the reply within HandshakeTimeout or the context ends.
// BIND also fails here if the address of the peer is not a TCP address.
// Reason: nobody else knows this connection, so it would stay open as long as the remote side keeps it.
// Source: issue #10. That it is closed before the return and not at some later time was chosen by the agents.
//
// What the client of BIND is told if the address of the peer cannot be reported is not a promise of this test.
func TestRemoteConnection_closedWhenSessionFailsBeforeRelaying(t *testing.T) {
	tcp, notTCP := net.Addr(localPeer), net.Addr(&net.UnixAddr{Name: "@remote", Net: "unix"})

	// Each setup prepares the command and returns the remote end of the connection that the command will use.
	commands := []struct {
		name    string
		request []byte
		replies int // successful ones before the reply that fails
		setup   func(t *testing.T, opts *Options, addr net.Addr) net.Conn
	}{
		{"CONNECT", commandTo(connect, localPeer), 0, func(t *testing.T, opts *Options, addr net.Addr) net.Conn {
			remote, proxy := net.Pipe()
			t.Cleanup(func() { _ = remote.Close() })
			opts.Connect = func(int, []byte, int) (net.Conn, error) { return reportedConn{proxy, addr}, nil }
			return remote
		}},
		{"BIND", bindToIP(net.IPv4zero.To4()), 1, func(t *testing.T, opts *Options, addr net.Addr) net.Conn {
			ls := newPeerListener()
			opts.Listen = ls.listen
			return ls.connect(t, addr)
		}},
	}

	failures := []struct {
		name string
		only string // the only command that fails this way, empty means both
		addr net.Addr
		opts Options
		act  func(s *session, stop func()) // makes the session fail after the replies that succeed
		want error                         // what onError gets, nil means any error
	}{
		{name: "client has gone", addr: tcp, want: io.ErrClosedPipe, act: func(s *session, _ func()) {
			s.receive(1) // the reply is on its way
			_ = s.client.Close()
		}},
		{name: "client does not take the reply", addr: tcp, want: os.ErrDeadlineExceeded,
			opts: Options{HandshakeTimeout: shortLimit}, act: func(s *session, _ func()) {
				s.receive(1)
			}},
		{name: "context ends during the reply", addr: tcp, want: context.Canceled, act: func(s *session, stop func()) {
			s.receive(1)
			stop()
		}},
		{name: "address is not a TCP address", only: "BIND", addr: notTCP, act: func(s *session, _ func()) {
			go func() { _, _ = io.Copy(io.Discard, s.client) }() // takes a reply, if there is one
		}},
	}

	for _, command := range commands {
		for _, failure := range failures {
			if failure.only != "" && failure.only != command.name {
				continue
			}
			t.Run(command.name+", "+failure.name, func(t *testing.T) {
				t.Parallel()
				ctx, stop := context.WithCancel(context.Background())
				defer stop()

				opts := failure.opts
				remote := command.setup(t, &opts, failure.addr)
				handle := with(ctx, newSOCKS5(t, opts))
				closedAtReturn := false
				s := startUnbufferedSession(t, func(conn io.ReadWriteCloser, onError func(error)) {
					handle(conn, onError)
					closedAtReturn = remote.SetDeadline(time.Time{}) != nil // fails if either end is closed
				}, clientKinds[0].wrap)

				s.greet()
				s.send(command.request...)
				for range command.replies {
					s.expectReply(succeeded)
				}
				failure.act(s, stop)

				errs := s.expectReturn()
				if len(errs) != 1 || failure.want != nil && !errors.Is(errs[0], failure.want) {
					t.Errorf("onError got %q, want one error that matches %v", errs, failure.want)
				}
				if !closedAtReturn {
					t.Error("the connection to the remote side was still open when Handle returned")
				}
			})
		}
	}
}
