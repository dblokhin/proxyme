package proxyme

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// reportedConn is a connection to the remote server that reports the given local address.
type reportedConn struct {
	net.Conn
	local net.Addr
}

func (c reportedConn) LocalAddr() net.Addr { return c.local }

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
