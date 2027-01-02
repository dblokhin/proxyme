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
	"time"
)

// Helpers of the tests that observe one whole session from outside: the client's end of the connection,
// the remote end, the calls of onError and the return of Handle.

// patience is how long a test waits for something that has to happen. It is far longer than the limits
// that the tests configure and shorter than the default ones, so only a broken promise uses it up.
const patience = 5 * time.Second

// clientKinds are the kinds of client connections that Handle must treat alike.
var clientKinds = []struct {
	name string
	wrap func(net.Conn) io.ReadWriteCloser
}{
	{"net.Conn", func(c net.Conn) io.ReadWriteCloser { return c }},
	{"without deadlines", func(c net.Conn) io.ReadWriteCloser { return struct{ io.ReadWriteCloser }{c} }},
	{"with own deadlines", func(c net.Conn) io.ReadWriteCloser { return ownDeadlineConn{c} }},
}

// ownDeadlineConn sets its own deadline on every call, as the connections of proxyme-server do.
// A deadline that somebody else has set on it is lost.
type ownDeadlineConn struct{ net.Conn }

func (c ownDeadlineConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(time.Hour))
	return c.Conn.Read(p)
}

func (c ownDeadlineConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(time.Hour))
	return c.Conn.Write(p)
}

// forEachClientKind runs the test in parallel for every kind of client connection.
func forEachClientKind(t *testing.T, test func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser)) {
	t.Helper()
	for _, kind := range clientKinds {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			test(t, kind.wrap)
		})
	}
}

type serveFunc func(conn io.ReadWriteCloser, onError func(error))

// session is a running call of Handle or HandleContext.
type session struct {
	t      *testing.T
	client net.Conn  // the client's end
	start  time.Time // not later than the call
	done   chan struct{}

	mu   sync.Mutex
	errs []error
}

// startSession runs serve on a local TCP connection. The test never closes the proxy's end
// before its cleanup, so a connection that the client sees closed was closed by the library.
func startSession(t *testing.T, serve serveFunc, wrap func(net.Conn) io.ReadWriteCloser) *session {
	t.Helper()

	ls := listenLocal(t)
	client, err := net.Dial("tcp", ls.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return runSession(t, serve, client, accept(t, ls), wrap)
}

// startUnbufferedSession is startSession on a connection where a write waits until the other end reads.
func startUnbufferedSession(t *testing.T, serve serveFunc, wrap func(net.Conn) io.ReadWriteCloser) *session {
	t.Helper()
	client, proxy := net.Pipe()
	return runSession(t, serve, client, proxy, wrap)
}

func runSession(t *testing.T, serve serveFunc, client, proxy net.Conn,
	wrap func(net.Conn) io.ReadWriteCloser) *session {
	t.Helper()
	t.Cleanup(func() {
		_ = client.Close()
		_ = proxy.Close()
	})

	s := &session{t: t, client: client, start: time.Now(), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		serve(wrap(proxy), func(err error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.errs = append(s.errs, err)
		})
	}()
	return s
}

func (s *session) send(data ...byte) {
	s.t.Helper()
	_ = s.client.SetWriteDeadline(time.Now().Add(patience))
	if _, err := s.client.Write(data); err != nil {
		s.t.Fatalf("client write: %v", err)
	}
}

func (s *session) receive(size int) []byte {
	s.t.Helper()
	return receive(s.t, s.client, size)
}

// greet agrees on no authentication.
func (s *session) greet() {
	s.t.Helper()
	s.send(protoVersion, 1, uint8(typeNoAuth))
	if got := s.receive(2); !bytes.Equal(got, []byte{protoVersion, uint8(typeNoAuth)}) {
		s.t.Fatalf("reply to the greeting: %v", got)
	}
}

func commandTo(command commandType, addr *net.TCPAddr) []byte {
	msg := append([]byte{protoVersion, uint8(command), 0, uint8(ipv4)}, addr.IP.To4()...)
	return append(msg, byte(addr.Port>>8), byte(addr.Port))
}

func connectToDomain(name string) []byte {
	msg := append([]byte{protoVersion, uint8(connect), 0, uint8(domainName), byte(len(name))}, name...)
	return append(msg, 0, 80)
}

// reply reads one reply to a command.
func (s *session) reply() (commandStatus, *net.TCPAddr) {
	s.t.Helper()
	head := s.receive(4)
	size := net.IPv4len
	switch addressType(head[3]) {
	case ipv6:
		size = net.IPv6len
	case domainName:
		size = int(s.receive(1)[0])
	}
	rest := s.receive(size + 2)
	return commandStatus(head[1]), &net.TCPAddr{IP: rest[:size], Port: int(rest[size])<<8 | int(rest[size+1])}
}

func (s *session) expectReply(want commandStatus) *net.TCPAddr {
	s.t.Helper()
	status, addr := s.reply()
	if status != want {
		s.t.Fatalf("reply status %d, want %d", status, want)
	}
	return addr
}

// relay brings a greeted session by CONNECT or BIND to relaying and returns the remote end.
func (s *session) relay(command commandType) net.Conn {
	s.t.Helper()

	if command == connect {
		ls := listenLocal(s.t)
		s.send(commandTo(connect, ls.Addr().(*net.TCPAddr))...)
		s.expectReply(succeeded)
		return accept(s.t, ls)
	}

	s.send(commandTo(bind, localPeer)...)
	remote, err := net.Dial("tcp", s.expectReply(succeeded).String())
	if err != nil {
		s.t.Fatalf("dial the BIND address: %v", err)
	}
	s.t.Cleanup(func() { _ = remote.Close() })
	s.expectReply(succeeded)
	return remote
}

// expectReturn waits until Handle has returned and gives the errors that onError had got by then.
func (s *session) expectReturn() []error {
	s.t.Helper()
	select {
	case <-s.done:
	case <-time.After(patience):
		s.t.Fatalf("the session still runs %v after its start", time.Since(s.start).Round(time.Millisecond))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]error(nil), s.errs...)
}

// expectOneError waits for the return and checks that onError was called once, with an error that matches want.
func (s *session) expectOneError(want error) {
	s.t.Helper()
	errs := s.expectReturn()
	if len(errs) != 1 || !errors.Is(errs[0], want) {
		s.t.Fatalf("onError got %q, want one error that matches %q", errs, want)
	}
}

// expectClosed checks that the client gets no further byte and that its connection is closed.
func (s *session) expectClosed() {
	s.t.Helper()
	expectClosed(s.t, "client", s.client)
}

func (s *session) expectNotBefore(limit time.Duration) {
	s.t.Helper()
	if passed := time.Since(s.start); passed < limit {
		s.t.Fatalf("ended after %v, before the limit of %v", passed, limit)
	}
}

func expectClosed(t *testing.T, name string, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(patience))
	n, err := conn.Read(make([]byte, 1))
	if n > 0 {
		t.Fatalf("the %s got a byte, want a closed connection", name)
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the connection of the %s is still open", name)
	}
}

// expectRelayed checks that data passes from one end to the other.
func expectRelayed(t *testing.T, from, to net.Conn) {
	t.Helper()
	want := []byte("data")
	_ = from.SetWriteDeadline(time.Now().Add(patience))
	if _, err := from.Write(want); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := receive(t, to, len(want)); !bytes.Equal(got, want) {
		t.Fatalf("relayed %q, want %q", got, want)
	}
}

func receive(t *testing.T, conn net.Conn, size int) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(patience))
	data := make([]byte, size)
	if _, err := io.ReadFull(conn, data); err != nil {
		t.Fatalf("read: %v", err)
	}
	return data
}

// localPeer is the address that BIND requests announce. The peers of the tests connect from this host.
var localPeer = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}

func listenLocal(t *testing.T) net.Listener {
	t.Helper()
	ls, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })
	return ls
}

func accept(t *testing.T, ls net.Listener) net.Conn {
	t.Helper()
	_ = ls.(*net.TCPListener).SetDeadline(time.Now().Add(patience))
	conn, err := ls.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// bindListener is a listener without deadlines, as Options.Listen may return one.
type bindListener struct{ net.Listener }

// listenOnce gives a function for Options.Listen and the listener that it returns.
func listenOnce(t *testing.T) (func() (net.Listener, error), net.Listener) {
	t.Helper()
	ls := listenLocal(t)
	return func() (net.Listener, error) { return bindListener{ls}, nil }, ls
}

func expectListenerClosed(t *testing.T, ls net.Listener) {
	t.Helper()
	_ = ls.(*net.TCPListener).SetDeadline(time.Now())
	if _, err := ls.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("the BIND listener is still open: %v", err)
	}
}

// newSOCKS5 creates a handler without authentication and, if opts do not say otherwise, with BIND on a local port.
func newSOCKS5(t *testing.T, opts Options) *SOCKS5 {
	t.Helper()
	opts.AllowNoAuth = true
	if opts.Listen == nil {
		opts.Listen = func() (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") }
	}
	socks5, err := New(opts)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	return socks5
}

// hangingName is a domain name whose resolution does not end while hangResolver is in effect.
const hangingName = "hanging.example"

// hangResolver lets every name resolution of the default resolver hang until its context ends.
// It replaces a global variable, so a test that calls it must not run in parallel with other tests.
// The returned channel gets a value when a resolution has started.
func hangResolver(t *testing.T) <-chan struct{} {
	t.Helper()
	started := make(chan struct{}, 1)
	previous := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = previous })

	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	return started
}
