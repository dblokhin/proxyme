package proxyme

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Helpers that the requirement tests of several topics use. The tests of one topic are in requirements_<topic>_test.go,
// a helper that only they use stands there too. Most tests observe one whole session from outside: the client's end of
// the connection, the remote end, the calls of onError and the return of Handle.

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

// memoryConn is one end of a connection in memory, for tests in a bubble of testing/synctest: the fake clock stands still
// while a goroutine waits for a real connection. It behaves as net.Pipe does, so a Write waits until the other end has
// read everything. Unlike net.Pipe it can end only its sending direction, has the addresses that the test gives it, and
// knows whether it was closed by its own holder. A deadline cannot tell this: net.Pipe refuses it also if only the other
// end is closed.
type memoryConn struct {
	in, out       net.Conn // one net.Pipe for each direction
	local, remote net.Addr
	other         *memoryConn
	closeOnce     sync.Once
	closed        chan struct{} // closed by Close of this end
}

// newMemoryConn returns both ends of a connection, the cleanup of the test closes them. The first end has the address
// local, the second one the address remote. A test of CONNECT gives one end to the proxy as the result of connect
// and is the remote server at the other one.
func newMemoryConn(t *testing.T, local, remote net.Addr) (*memoryConn, *memoryConn) {
	t.Helper()
	firstIn, secondOut := net.Pipe()
	secondIn, firstOut := net.Pipe()
	first := &memoryConn{in: firstIn, out: firstOut, local: local, remote: remote, closed: make(chan struct{})}
	second := &memoryConn{in: secondIn, out: secondOut, local: remote, remote: local, closed: make(chan struct{})}
	first.other, second.other = second, first
	t.Cleanup(func() {
		_ = first.Close()
		_ = second.Close()
	})
	return first, second
}

func (c *memoryConn) Read(p []byte) (int, error)         { return c.in.Read(p) }
func (c *memoryConn) Write(p []byte) (int, error)        { return c.out.Write(p) }
func (c *memoryConn) CloseWrite() error                  { return c.out.Close() }
func (c *memoryConn) LocalAddr() net.Addr                { return c.local }
func (c *memoryConn) RemoteAddr() net.Addr               { return c.remote }
func (c *memoryConn) SetReadDeadline(at time.Time) error { return c.in.SetReadDeadline(at) }

func (c *memoryConn) SetWriteDeadline(at time.Time) error { return c.out.SetWriteDeadline(at) }

func (c *memoryConn) SetDeadline(at time.Time) error {
	return errors.Join(c.SetReadDeadline(at), c.SetWriteDeadline(at))
}

func (c *memoryConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return errors.Join(c.in.Close(), c.out.Close())
}

// isClosed tells whether the holder of this end has closed it.
func (c *memoryConn) isClosed() bool { return isClosed(c.closed) }

// isClosed tells whether a channel that never gets a value is closed.
func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// startMemorySession is startSession on a connection in memory. The client of the session is a *memoryConn, its field
// other is the end of the proxy.
func startMemorySession(t *testing.T, serve serveFunc, wrap func(net.Conn) io.ReadWriteCloser) *session {
	t.Helper()
	client, proxy := newMemoryConn(t, tcpAddr("192.0.2.10", 40000), tcpAddr("192.0.2.1", 1080))
	return runSession(t, serve, client, proxy, wrap)
}

// expectAfter checks on the fake clock that event is over exactly after the time d from now on. event waits for
// something that the proxy does. 0 means at once.
func expectAfter(t *testing.T, d time.Duration, event func()) {
	t.Helper()
	start := time.Now()
	time.Sleep(d - 1) // event itself may wait no longer than patience
	event()
	if passed := time.Since(start); passed != d {
		t.Fatalf("it took %v, want exactly %v", passed, d)
	}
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

// TestMain gives all tests one resolver of the system, so that none of them needs a network or has to replace the global
// variable while others use it. The resolver answers by the name:
//   - peer.example and every name beneath it have the addresses systemAddresses,
//   - hanging.example and every name beneath it never get an answer,
//   - all other names do not exist.
//
// Two lookups of the same name at the same time share one query, which does not work across bubbles of testing/synctest.
// So each test takes a name of its own from ownName.
func TestMain(m *testing.M) {
	net.DefaultResolver = resolverOf(func(name string) dnsAnswer {
		beneath := func(domain string) bool { return name == domain || strings.HasSuffix(name, "."+domain) }
		switch {
		case beneath(knownName):
			return dnsAnswer{addresses: systemAddresses}
		case beneath(hangingName):
			return dnsAnswer{none: true}
		default:
			return dnsAnswer{unknownName: true}
		}
	})
	// The package net creates a channel at its first lookup and keeps it. If this happened in a bubble, a lookup outside
	// of it would end the program.
	_, _ = net.DefaultResolver.LookupIP(context.Background(), "ip", "first-lookup.example")

	m.Run()
}

// knownName is a domain name that the resolver of TestMain knows, its addresses are systemAddresses.
const knownName = "peer.example"

var systemAddresses = []net.IP{net.IPv4(10, 1, 2, 3), net.IPv4(10, 1, 2, 4), net.ParseIP("2001:db8::1")}

// ownName returns a name beneath domain that no other test uses.
func ownName(t *testing.T, domain string) string {
	t.Helper()
	hash := fnv.New64a()
	_, _ = hash.Write([]byte(t.Name()))
	return fmt.Sprintf("t%x.%s", hash.Sum64(), domain)
}

// endLookups lets the lookups that a test in a bubble has interrupted come to their end: the query of an interrupted
// lookup goes on in the background until the resolver gives it up. Call it at the beginning of the test.
func endLookups(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { time.Sleep(time.Minute) })
}

// answerNames lets the default resolver find the addresses for every name, without a network.
// It replaces a global variable, so a test that calls it must not run in parallel with other tests.
func answerNames(t *testing.T, addresses ...net.IP) {
	t.Helper()
	previous := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = previous })

	net.DefaultResolver = resolverOf(func(string) dnsAnswer { return dnsAnswer{addresses: addresses} })
}

// dnsAnswer is what a name server knows about a name.
type dnsAnswer struct {
	addresses   []net.IP
	unknownName bool // the name does not exist
	none        bool // the server does not answer
}

// resolverOf returns a resolver whose name server is in memory and answers by find.
func resolverOf(find func(name string) dnsAnswer) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer server.Close()
				for answerQuery(server, find) == nil {
				}
			}()
			return client, nil
		},
	}
}

// answerQuery answers one DNS query for A or AAAA records on a stream connection, see RFC 1035.
func answerQuery(conn io.ReadWriter, find func(name string) dnsAnswer) error {
	const (
		headerLen = 12
		typeA     = 1
		typeAAAA  = 28
	)
	var size uint16
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		return err
	}
	query := make([]byte, size)
	if _, err := io.ReadFull(conn, query); err != nil {
		return err
	}

	var labels []string
	end := headerLen
	for query[end] != 0 {
		next := end + int(query[end]) + 1
		labels = append(labels, string(query[end+1:next]))
		end = next
	}
	end += 5 // the last label, type and class
	queryType := binary.BigEndian.Uint16(query[end-4:])

	found := find(strings.Join(labels, "."))
	if found.none {
		return nil
	}

	var (
		count   uint16
		records []byte
		status  byte = 0x80 // no error
	)
	if found.unknownName {
		status = 0x83
	}
	for _, address := range found.addresses {
		recordType, data := uint16(typeAAAA), []byte(address.To16())
		if v4 := address.To4(); v4 != nil {
			recordType, data = typeA, v4
		}
		if recordType != queryType {
			continue
		}
		count++
		records = append(records, 0xc0, headerLen) // the name of the question
		records = binary.BigEndian.AppendUint16(records, recordType)
		records = append(records, 0, 1, 0, 0, 0, 60) // class IN, 60 s
		records = binary.BigEndian.AppendUint16(records, uint16(len(data)))
		records = append(records, data...)
	}

	answer := append([]byte{query[0], query[1], 0x81, status, 0, 1}, byte(count>>8), byte(count), 0, 0, 0, 0)
	answer = append(answer, query[headerLen:end]...)
	answer = append(answer, records...)
	_, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
	return err
}

// shortLimit is a limit that a test waits for.
const shortLimit = 200 * time.Millisecond

// with gives HandleContext the form of Handle.
func with(ctx context.Context, socks5 *SOCKS5) serveFunc {
	return func(conn io.ReadWriteCloser, onError func(error)) { socks5.HandleContext(ctx, conn, onError) }
}

// reportedConn is a connection to the remote server that reports the given local address.
type reportedConn struct {
	net.Conn
	local net.Addr
}

func (c reportedConn) LocalAddr() net.Addr { return c.local }

// unknownAddrs are the addresses that no reply can name. Options.Connect and Options.Listen may return connections
// and listeners of any kind, so each of them may turn up.
var unknownAddrs = []struct {
	name string
	addr net.Addr
}{
	{"Unix address", &net.UnixAddr{Name: "@tunnel", Net: "unix"}},
	{"UDP address", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 7}},
	{"address of net.Pipe", pipeAddr()},
	{"no address", nil},
	{"nil TCP address", (*net.TCPAddr)(nil)},
	{"TCP address without IP", &net.TCPAddr{}},
	{"TCP address with only a port", &net.TCPAddr{Port: 7}},
	{"IP of 3 bytes", &net.TCPAddr{IP: make(net.IP, 3), Port: 7}},
	{"IP of 5 bytes", &net.TCPAddr{IP: make(net.IP, 5), Port: 7}},
	{"IP of 15 bytes", &net.TCPAddr{IP: make(net.IP, 15), Port: 7}},
	{"IP of 17 bytes", &net.TCPAddr{IP: make(net.IP, 17), Port: 7}},
}

func pipeAddr() net.Addr {
	conn, _ := net.Pipe()
	return conn.LocalAddr()
}

// peerListener is a listener for Options.Listen without a network. The test decides from which address a peer connects.
type peerListener struct {
	incoming chan net.Conn
	closed   chan struct{}
	close    sync.Once
	calls    atomic.Int32 // of Options.Listen
}

func newPeerListener() *peerListener {
	return &peerListener{incoming: make(chan net.Conn, 1000), closed: make(chan struct{})}
}

func (l *peerListener) listen() (net.Listener, error) {
	l.calls.Add(1)
	return l, nil
}

func (l *peerListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.incoming:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *peerListener) Close() error {
	l.close.Do(func() { close(l.closed) })
	return nil
}

func (l *peerListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1080} }

type peerConn struct {
	net.Conn
	remote net.Addr
}

func (c peerConn) RemoteAddr() net.Addr { return c.remote }

// connect lets a peer connect from the address and returns the end of the peer.
func (l *peerListener) connect(t *testing.T, from net.Addr) net.Conn {
	t.Helper()
	peer, proxy := net.Pipe()
	t.Cleanup(func() {
		_ = peer.Close()
		_ = proxy.Close()
	})
	l.incoming <- peerConn{proxy, from}
	return peer
}

// dial is connect with a connection that can end only its sending direction, as TCP connections can. The field other of
// the result is the end of the proxy.
func (l *peerListener) dial(t *testing.T, from net.Addr) *memoryConn {
	t.Helper()
	peer, proxy := newMemoryConn(t, from, l.Addr())
	l.incoming <- proxy
	return peer
}

func (l *peerListener) expectNotCalled(t *testing.T) {
	t.Helper()
	if calls := l.calls.Load(); calls != 0 {
		t.Errorf("Listen was called %d times, want none", calls)
	}
}

func tcpAddr(ip string, port int) *net.TCPAddr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: port} }

// bindToIP is a BIND request with an address of type IPv4 or IPv6, depending on the length of ip.
func bindToIP(ip net.IP) []byte {
	kind := ipv4
	if len(ip) == net.IPv6len {
		kind = ipv6
	}
	msg := append([]byte{protoVersion, uint8(bind), 0, uint8(kind)}, ip...)
	return append(msg, 0, 21)
}

// startBind starts a session of a client that has sent the BIND request.
func startBind(t *testing.T, socks5 *SOCKS5, request []byte) *session {
	t.Helper()
	s := startSession(t, socks5.Handle, clientKinds[0].wrap)
	s.greet()
	s.send(request...)
	return s
}

// expectNoFurtherReply checks that the client gets nothing more from a session that has ended.
func (s *session) expectNoFurtherReply() {
	s.t.Helper()
	s.expectReturn()
	_ = s.client.SetReadDeadline(time.Now().Add(shortLimit / 4))
	if n, _ := s.client.Read(make([]byte, 1)); n > 0 {
		s.t.Fatal("the client got more than the expected replies")
	}
}

// ending is a connection that ends its sending direction by the given function.
type ending struct {
	net.Conn
	closeWrite func() error
}

func (c ending) CloseWrite() error { return c.closeWrite() }

type connKind struct {
	name string
	wrap func(net.Conn) net.Conn
}

var (
	// endingKinds are connections that can end only their sending direction.
	endingKinds = []connKind{
		{"*net.TCPConn", func(c net.Conn) net.Conn { return c }},
		{"own CloseWrite", func(c net.Conn) net.Conn { return ending{c, c.(*net.TCPConn).CloseWrite} }},
	}
	// notEndingKinds are connections that cannot do it.
	notEndingKinds = []connKind{
		{"no CloseWrite", func(c net.Conn) net.Conn { return struct{ net.Conn }{c} }},
		{"failing CloseWrite", func(c net.Conn) net.Conn {
			return ending{c, func() error { return errors.New("refused by the test") }}
		}},
	}
)

// endingConn is a connection that can end its sending direction.
type endingConn interface {
	net.Conn
	CloseWrite() error
}

// sendAndEnd sends data and ends the sending direction. It may run in its own goroutine.
func sendAndEnd(conn endingConn, data []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(patience))
	if _, err := conn.Write(data); err != nil {
		return err
	}
	return conn.CloseWrite()
}

// expectStream checks that conn gets exactly want and then the end of the stream.
func expectStream(t *testing.T, conn net.Conn, want []byte) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(patience))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("got %d of %d bytes and then %v, want the end of the stream", len(got), len(want), err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes that differ from the %d sent ones", len(got), len(want))
	}
}

// pattern returns data in which a lost, doubled or moved portion is visible.
func pattern(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i % 251)
	}
	return data
}

// truncated reports the end of the stream as a failure, as tls.Conn does without a closing message.
type truncated struct{ ending }

func truncate(c net.Conn) truncated { return truncated{ending{c, c.(endingConn).CloseWrite}} }

func (c truncated) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF { //nolint
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// reset breaks the connection, the peer gets no end of the stream.
func reset(conn *net.TCPConn) {
	_ = conn.SetLinger(0)
	_ = conn.Close()
}

// relaying describes a session that relays data. The zero values are the defaults.
type relaying struct {
	command commandType
	ctx     context.Context
	opts    Options
	client  func(net.Conn) io.ReadWriteCloser // wraps the connection to the client
	server  func(net.Conn) net.Conn           // wraps the connection to the remote server
}

// relayed is a session with the remote end and the two connections that the proxy holds.
type relayed struct {
	*session
	server *net.TCPConn
	held   struct{ client, server net.Conn } // to be read after the return of Handle
}

// wrapListener passes every accepted connection through wrap.
type wrapListener struct {
	net.Listener
	wrap func(net.Conn) net.Conn
}

func (l wrapListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.wrap(conn), nil
}

// open starts the session, nothing has been sent yet.
func (r relaying) open(t *testing.T) *relayed {
	t.Helper()
	res := &relayed{}

	holdServer := func(conn net.Conn) net.Conn {
		res.held.server = conn
		if r.server != nil {
			return r.server(conn)
		}
		return conn
	}
	r.opts.Connect = func(_ int, addr []byte, port int) (net.Conn, error) {
		conn, err := net.DialTCP("tcp", nil, &net.TCPAddr{IP: addr, Port: port})
		if err != nil {
			return nil, err
		}
		return holdServer(conn), nil
	}
	r.opts.Listen = func() (net.Listener, error) {
		ls, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		return wrapListener{ls, holdServer}, nil
	}

	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	res.session = startSession(t, with(ctx, newSOCKS5(t, r.opts)), func(conn net.Conn) io.ReadWriteCloser {
		res.held.client = conn
		if r.client != nil {
			return r.client(conn)
		}
		return conn
	})
	return res
}

// start brings the session to relaying.
func (r relaying) start(t *testing.T) *relayed {
	t.Helper()
	res := r.open(t)
	res.greet()
	res.server = res.relay(r.command).(*net.TCPConn)
	return res
}

// ends returns the end that finishes sending and the other one.
func (r *relayed) ends(clientFirst bool) (first, second *net.TCPConn) {
	if clientFirst {
		return r.client.(*net.TCPConn), r.server
	}
	return r.server, r.client.(*net.TCPConn)
}

// expectHeldClosed checks that Handle has returned and that the proxy has closed both connections.
func (r *relayed) expectHeldClosed() []error {
	r.t.Helper()
	errs := r.expectReturn()
	for name, conn := range map[string]net.Conn{"client": r.held.client, "remote server": r.held.server} {
		if err := conn.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
			r.t.Errorf("the connection to the %s is still open after the return", name)
		}
	}
	return errs
}

// expectNormalEnd is expectHeldClosed for a session that has not failed.
func (r *relayed) expectNormalEnd() {
	r.t.Helper()
	if errs := r.expectHeldClosed(); len(errs) > 0 {
		r.t.Errorf("onError got %q, want no call", errs)
	}
}

// forEachRelaying runs the test in parallel after CONNECT and BIND, with the idle limit and without it.
// Without it the library may relay TCP connections in another way.
func forEachRelaying(t *testing.T, test func(t *testing.T, r relaying)) {
	t.Helper()
	for commandName, command := range map[string]commandType{"CONNECT": connect, "BIND": bind} {
		for limitName, limit := range map[string]time.Duration{"idle limit": 0, "no idle limit": -1} {
			t.Run(commandName+", "+limitName, func(t *testing.T) {
				t.Parallel()
				test(t, relaying{command: command, opts: Options{IdleTimeout: limit}})
			})
		}
	}
}

// maskGSSAPI accepts every client and protects data by a mask, so data that bypasses it is visible.
type maskGSSAPI struct{}

func (maskGSSAPI) AcceptContext([]byte) (bool, []byte, error)      { return true, []byte("accepted"), nil }
func (maskGSSAPI) AcceptProtectionLevel(level byte) (byte, error)  { return level, nil }
func (maskGSSAPI) Encode(data []byte) (output []byte, err error)   { return mask(data), nil }
func (maskGSSAPI) Decode(token []byte) (payload []byte, err error) { return mask(token), nil }

func mask(data []byte) []byte {
	res := make([]byte, len(data))
	for i, b := range data {
		res[i] = b ^ 0x55
	}
	return res
}

func gssMessage(messageType uint8, token []byte) []byte {
	return append([]byte{subnVersion, messageType, byte(len(token) >> 8), byte(len(token))}, token...)
}

// receiveGSS reads messages from the client's end until they have brought size bytes of data.
func (s *session) receiveGSS(messageType uint8, size int) []byte {
	s.t.Helper()
	var data []byte
	for len(data) < size {
		head := s.receive(4)
		if head[0] != subnVersion || head[1] != messageType {
			s.t.Fatalf("head of a GSSAPI message: %v", head)
		}
		data = append(data, mask(s.receive(int(head[2])<<8|int(head[3])))...)
	}
	return data
}

// greetGSS authenticates the client by GSSAPI.
func (s *session) greetGSS() {
	s.t.Helper()
	s.send(protoVersion, 1, uint8(typeGSSAPI))
	if got := s.receive(2); !bytes.Equal(got, []byte{protoVersion, uint8(typeGSSAPI)}) {
		s.t.Fatalf("reply to the greeting: %v", got)
	}
	s.send(gssMessage(gssAuthentication, []byte("token"))...)
	s.receiveGSS(gssAuthentication, 1)
	s.send(gssMessage(gssProtection, mask([]byte{1}))...)
	s.receiveGSS(gssProtection, 1)
}

// sendGSSCommand sends a command after greetGSS.
func (s *session) sendGSSCommand(command []byte) {
	s.t.Helper()
	s.send(gssMessage(gssEncapsulation, mask(command))...)
}

// gssClient is the client's end of a connection after the GSSAPI authentication with maskGSSAPI. It sends and receives
// data in GSSAPI messages.
type gssClient struct {
	net.Conn
	added int // how many bytes Encode of the proxy puts in front of the data
	rest  []byte
}

// gssMaxPart is the largest part of the data that gssClient puts into one message.
const gssMaxPart = gssMaxTokenSize

func (c *gssClient) Read(p []byte) (int, error) {
	for len(c.rest) == 0 {
		head := make([]byte, 4)
		if _, err := io.ReadFull(c.Conn, head); err != nil {
			return 0, err
		}
		if head[0] != subnVersion || head[1] != gssEncapsulation {
			return 0, fmt.Errorf("head of a GSSAPI message: %v", head)
		}
		token := make([]byte, int(head[2])<<8|int(head[3]))
		if _, err := io.ReadFull(c.Conn, token); err != nil {
			return 0, err
		}
		if len(token) < c.added {
			return 0, fmt.Errorf("a token of %d bytes, want at least %d", len(token), c.added)
		}
		c.rest = mask(token[c.added:])
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func (c *gssClient) Write(p []byte) (int, error) {
	for sent := 0; sent < len(p); {
		part := p[sent:min(len(p), sent+gssMaxPart)]
		if _, err := c.Conn.Write(gssMessage(gssEncapsulation, mask(part))); err != nil {
			return sent, err
		}
		sent += len(part)
	}
	return len(p), nil
}

func (c *gssClient) CloseWrite() error { return c.Conn.(endingConn).CloseWrite() }

// waitKind is a kind of client whose BIND waits.
type waitKind struct {
	name string
	wrap func(net.Conn) io.ReadWriteCloser
	gss  bool // the client authenticates by GSSAPI
}

// bindWait describes a session in which BIND waits for its peer. The zero values are the defaults.
type bindWait struct {
	kind       waitKind
	opts       Options                 // Listen: a TCP listener on the local host
	command    []byte                  // BIND for localPeer
	with       []byte                  // data that the client sends right after the command, before the first reply
	thenEnd    bool                    // the client finishes sending right after this
	unbuffered bool                    // a write of the proxy to the client waits until the client reads
	conn       func(net.Conn) net.Conn // wraps the proxy's end of the client connection, beneath kind.wrap
	accepted   func(net.Conn) net.Conn // wraps the connections that the default listener accepts
}

// waiting is such a session after the first reply.
type waiting struct {
	*session
	listener       net.Listener // the default one, nil if the test has its own
	raw            net.Conn     // the client's end without GSSAPI
	closedAtReturn bool         // the client connection was closed when Handle returned, to be read after that
}

func (b bindWait) start(t *testing.T) *waiting {
	t.Helper()
	w := &waiting{}

	if b.opts.Listen == nil {
		b.opts.Listen, w.listener = listenOnce(t)
		if b.accepted != nil {
			ls := wrapListener{w.listener, b.accepted}
			b.opts.Listen = func() (net.Listener, error) { return ls, nil }
		}
	}
	if b.kind.gss && b.opts.GSSAPI == nil {
		b.opts.GSSAPI = func() (GSSAPI, error) { return maskGSSAPI{}, nil }
	}
	if b.command == nil {
		b.command = commandTo(bind, localPeer)
	}

	socks5 := newSOCKS5(t, b.opts)
	held := make(chan net.Conn, 1)
	serve := func(conn io.ReadWriteCloser, onError func(error)) {
		socks5.Handle(conn, onError)
		w.closedAtReturn = (<-held).SetDeadline(time.Time{}) != nil
	}
	wrap := func(conn net.Conn) io.ReadWriteCloser {
		held <- conn
		if b.conn != nil {
			conn = b.conn(conn)
		}
		return b.kind.wrap(conn)
	}
	startAny := startSession
	if b.unbuffered {
		startAny = startUnbufferedSession
	}
	w.session = startAny(t, serve, wrap)
	w.raw = w.client

	if b.kind.gss {
		w.greetGSS()
		w.sendGSSCommand(b.command)
		w.client = &gssClient{Conn: w.raw}
	} else {
		w.greet()
		w.send(b.command...)
	}
	if len(b.with) > 0 {
		w.send(b.with...)
	}
	if b.thenEnd {
		w.finish()
	}
	w.expectReply(succeeded)
	return w
}

// finish ends the sending direction of the client.
func (w *waiting) finish() {
	w.t.Helper()
	if err := w.client.(endingConn).CloseWrite(); err != nil {
		w.t.Fatalf("close write: %v", err)
	}
}

// connect lets the expected peer connect to the default listener.
func (w *waiting) connect() *net.TCPConn {
	w.t.Helper()
	peer, err := net.Dial("tcp", w.listener.Addr().String())
	if err != nil {
		w.t.Fatalf("dial the BIND address: %v", err)
	}
	w.t.Cleanup(func() { _ = peer.Close() })
	return peer.(*net.TCPConn)
}

// expectReleased checks that Handle has returned after it has closed the client connection and the default listener.
func (w *waiting) expectReleased() []error {
	w.t.Helper()
	errs := w.expectReturn()
	if !w.closedAtReturn {
		w.t.Errorf("the client connection was still open when Handle returned, onError got %q", errs)
	}
	if w.listener != nil {
		expectListenerClosed(w.t, w.listener)
	}
	return errs
}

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

// run sends each message after the reply to the previous one and checks the replies.
func (s *session) run(exchanges []exchange) {
	s.t.Helper()
	for _, e := range exchanges {
		s.send(e.request...)
		if got := s.receive(len(e.reply)); !bytes.Equal(got, e.reply) {
			s.t.Fatalf("reply %x, want %x", got, e.reply)
		}
	}
}

type fakeRWCloser struct {
	fnWrite func(p []byte) (n int, err error)
	fnRead  func(p []byte) (n int, err error)
	fnClose func() error
}

func (f fakeRWCloser) Write(p []byte) (n int, err error) {
	return f.fnWrite(p)
}

func (f fakeRWCloser) Read(p []byte) (n int, err error) {
	return f.fnRead(p)
}

func (f fakeRWCloser) Close() error {
	return f.fnClose()
}
