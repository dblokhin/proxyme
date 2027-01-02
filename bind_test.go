package proxyme

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The tests of whom BIND connects the client with. A "stranger" is a peer that connects from another address
// than the one that the client has named in its request.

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

// bindToName is a BIND request with a domain name.
func bindToName(name string) []byte {
	msg := append([]byte{protoVersion, uint8(bind), 0, uint8(domainName), byte(len(name))}, name...)
	return append(msg, 0, 21)
}

// resolveTo gives a function for SOCKS5.resolve that knows every name.
func resolveTo(addresses ...net.IP) func(context.Context, string) ([]net.IP, error) {
	return func(context.Context, string) ([]net.IP, error) { return addresses, nil }
}

// startBind starts a session of a client that has sent the BIND request.
func startBind(t *testing.T, socks5 *SOCKS5, request []byte) *session {
	t.Helper()
	s := startSession(t, socks5.Handle, clientKinds[0].wrap)
	s.greet()
	s.send(request...)
	return s
}

// expectPeer checks that the next thing that the client gets is the second reply with the address of the peer,
// and that data is then relayed both ways.
func (s *session) expectPeer(peer net.Conn, from *net.TCPAddr) {
	s.t.Helper()
	got := s.expectReply(succeeded)
	if !got.IP.Equal(from.IP) || got.Port != from.Port {
		s.t.Fatalf("the second reply names the peer %v, want %v", got, from)
	}
	expectRelayed(s.t, s.client, peer)
	expectRelayed(s.t, peer, s.client)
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

// BIND with an IPv4 or IPv6 address: if a peer connects from this address, the client gets the second reply with
// the address and port of the peer, then data is relayed both ways. The port in the request is not compared.
// Reason: this is the purpose of BIND. The client names the port of the service, but the peer usually connects
// from another one, in FTP 21 and 20.
// Source: follows from issue #8, that the port is not compared was chosen by the agents.
//
// The same IPv4 address written as IPv4 on one side and as IPv4-mapped IPv6 (::ffff:a.b.c.d) on the other
// is the same address.
// Reason: a listener on [::] reports IPv4 peers in the mapped form.
// Source: chosen by the agents in issue #8.
func TestBind_acceptsNamedPeer(t *testing.T) {
	v4, mapped := net.IPv4(10, 1, 2, 3).To4(), net.IPv4(10, 1, 2, 3).To16()
	v6 := net.ParseIP("2001:db8::1")

	tests := []struct {
		name  string
		named net.IP // the request has the port 21
		from  *net.TCPAddr
	}{
		{"IPv4, other port", v4, &net.TCPAddr{IP: v4, Port: 20}},
		{"IPv4, same port", v4, &net.TCPAddr{IP: v4, Port: 21}},
		{"IPv6, other port", v6, &net.TCPAddr{IP: v6, Port: 20}},
		{"IPv6, same port", v6, &net.TCPAddr{IP: v6, Port: 21}},
		{"IPv4, peer in the mapped form", v4, &net.TCPAddr{IP: mapped, Port: 20}},
		{"IPv4-mapped IPv6, peer as IPv4", mapped, &net.TCPAddr{IP: v4, Port: 20}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ls := newPeerListener()
			s := startBind(t, newSOCKS5(t, Options{Listen: ls.listen}), bindToIP(tt.named))
			s.expectReply(succeeded)
			s.expectPeer(ls.connect(t, tt.from), tt.from)
		})
	}
}

// A stranger that connects while BIND waits is disconnected. No byte passes between it and the client, and the client
// gets no reply about it. BIND goes on waiting: the expected peer is served even after several strangers.
// Reason: only the named host may reach the client. Ending BIND instead would let any host break it.
// Source: follows from issue #8.
//
// A connection whose RemoteAddr is not a TCP address is a stranger too, whatever it says.
// Reason: what cannot be checked is not let in.
// Source: chosen by the agents in issue #8.
//
// So is a connection that reports no address at all, a nil *net.TCPAddr or one whose IP has not 4 or 16 bytes.
// Reason: the same. Options.Listen may return a listener of any kind, and none of them may crash the program.
// Source: follows from issue #8, settled in issue #16.
//
// onError is not called for a stranger.
// Reason: it is not an error of the session, and strangers could flood the log.
// Source: chosen by the agents in issue #8.
func TestBind_disconnectsStrangers(t *testing.T) {
	expected4, expected6 := tcpAddr("10.1.2.3", 20), tcpAddr("2001:db8::1", 20)

	unknown := []net.Addr{
		&net.TCPAddr{IP: net.IP{10, 1, 2, 3, 0}, Port: 20}, // begins like the expected IPv4 address
		&net.TCPAddr{IP: expected6.IP[:15], Port: 20},
	}
	for _, u := range unknownAddrs {
		unknown = append(unknown, u.addr)
	}

	tests := []struct {
		name      string
		named     net.IP
		expected  *net.TCPAddr
		strangers []net.Addr
	}{
		{"IPv4", expected4.IP.To4(), expected4, []net.Addr{
			tcpAddr("10.9.9.9", 20),
			tcpAddr("10.1.2.4", 21), // the port of the request
			tcpAddr("2001:db8::1", 20),
			tcpAddr("::a01:203", 20), // the same last four bytes, but not the mapped form
		}},
		{"IPv6", expected6.IP, expected6, []net.Addr{
			tcpAddr("2001:db8::2", 20),
			tcpAddr("2001:db9::1", 21),
			tcpAddr("10.1.2.3", 20),
		}},
		{"not a TCP address", expected4.IP.To4(), expected4, []net.Addr{
			&net.UnixAddr{Name: "@peer", Net: "unix"},
			&net.UDPAddr{IP: expected4.IP, Port: 20},
		}},
		{"IPv4, unknown address", expected4.IP.To4(), expected4, unknown},
		{"IPv6, unknown address", expected6.IP, expected6, unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ls := newPeerListener()
			s := startBind(t, newSOCKS5(t, Options{Listen: ls.listen}), bindToIP(tt.named))
			s.expectReply(succeeded)

			for _, from := range tt.strangers {
				stranger := ls.connect(t, from)
				go func() { _, _ = stranger.Write([]byte("for the client")) }()
				expectClosed(t, fmt.Sprintf("stranger %#v", from), stranger)
			}

			peer := ls.connect(t, tt.expected)
			s.expectPeer(peer, tt.expected)

			_ = s.client.Close()
			_ = peer.Close()
			if errs := s.expectReturn(); len(errs) != 0 {
				t.Errorf("onError got %q, want no call", errs)
			}
		})
	}
}

// BIND with the address 0.0.0.0 or :: accepts the first peer from any address. ::ffff:0.0.0.0 is 0.0.0.0.
// Reason: the client says that it does not know the address. RFC 1928 uses zeros in this sense for UDP ASSOCIATE.
// Source: chosen by the agents in issue #8.
//
// The same holds if the client has sent this address in text form as a domain name.
// Reason: the client wrote the address itself, it does not come from a DNS answer.
// Source: chosen by the agents in issue #8.
func TestBind_unspecifiedAddressTurnsCheckOff(t *testing.T) {
	requests := map[string][]byte{
		"0.0.0.0":            bindToIP(net.IPv4zero.To4()),
		"::":                 bindToIP(net.IPv6zero),
		"::ffff:0.0.0.0":     bindToIP(net.IPv4zero.To16()),
		"0.0.0.0 as a name":  bindToName("0.0.0.0"),
		"two colons, a name": bindToName("::"),
	}
	for name, request := range requests {
		t.Run(name, func(t *testing.T) {
			for _, from := range []*net.TCPAddr{tcpAddr("10.9.9.9", 20), tcpAddr("2001:db8::2", 20)} {
				ls := newPeerListener()
				s := startBind(t, newSOCKS5(t, Options{Listen: ls.listen}), request)
				s.expectReply(succeeded)
				s.expectPeer(ls.connect(t, from), from)
			}
		})
	}

	// Without the check, a peer whose address is not a TCP address is not a stranger. But the second reply cannot
	// name it, so the client gets X'01' (general failure) instead.
	t.Run("peer without a TCP address", func(t *testing.T) {
		ls := newPeerListener()
		s := startBind(t, newSOCKS5(t, Options{Listen: ls.listen}), requests["0.0.0.0"])
		s.expectReply(succeeded)
		peer := ls.connect(t, &net.UnixAddr{Name: "@peer", Net: "unix"})
		s.expectReply(sockFailure)
		s.expectNoFurtherReply()
		expectClosed(t, "peer", peer)
	})
}

// BIND with a domain name that is an IP address in text form treats it as this address: its peer is accepted,
// a stranger is disconnected, and nothing is resolved.
// Reason: the client wrote the address itself, a DNS answer has no say in it.
// Source: chosen by the agents in issue #8.
func TestBind_nameThatIsAddressStandsForIt(t *testing.T) {
	for _, name := range []string{"10.1.2.3", "::ffff:10.1.2.3", "2001:db8::1"} {
		t.Run(name, func(t *testing.T) {
			ls := newPeerListener()
			socks5 := newSOCKS5(t, Options{Listen: ls.listen})
			socks5.resolve = func(_ context.Context, name string) ([]net.IP, error) {
				t.Errorf("%q was resolved", name)
				return nil, errors.New("refused by the test")
			}
			s := startBind(t, socks5, bindToName(name))
			s.expectReply(succeeded)
			expectClosed(t, "stranger", ls.connect(t, tcpAddr("10.9.9.9", 20)))
			expected := tcpAddr(name, 20)
			s.expectPeer(ls.connect(t, expected), expected)
		})
	}
}

// BIND with a domain name: the proxy resolves the name once, before it calls Listen and sends the first reply.
// A peer from any of the resolved addresses is accepted, a stranger is disconnected. 0.0.0.0 and :: among
// the addresses do not count, they do not turn the check off.
// Reason: the check must hold for names too, and a host may have several addresses. Only the client can turn
// the check off, not an answer of the DNS: filtering resolvers answer 0.0.0.0.
// Source: chosen by the agents in issue #8.
func TestBind_nameStandsForAllItsAddresses(t *testing.T) {
	const name = "peer.example"
	first, second, third := tcpAddr("10.1.2.3", 20), tcpAddr("10.1.2.4", 20), tcpAddr("2001:db8::1", 20)
	all := []net.IP{first.IP.To4(), second.IP.To16(), third.IP}

	tests := []struct {
		name      string
		addresses []net.IP
		expected  *net.TCPAddr
	}{
		{"first address", all, first},
		{"second address", all, second},
		{"third address", all, third},
		{"IPv4, peer in the mapped form", []net.IP{first.IP.To4()}, &net.TCPAddr{IP: first.IP.To16(), Port: 20}},
		{"mapped form, peer as IPv4", []net.IP{first.IP.To16()}, &net.TCPAddr{IP: first.IP.To4(), Port: 20}},
		{"zeros among the addresses", []net.IP{net.IPv4zero, net.IPv4zero.To4(), net.IPv6zero, first.IP}, first},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				mu    sync.Mutex
				calls []string
			)
			record := func(call string) {
				mu.Lock()
				defer mu.Unlock()
				calls = append(calls, call)
			}

			ls := newPeerListener()
			socks5 := newSOCKS5(t, Options{Listen: func() (net.Listener, error) {
				record("listen")
				return ls.listen()
			}})
			socks5.resolve = func(_ context.Context, name string) ([]net.IP, error) {
				record("resolve " + name)
				return tt.addresses, nil
			}

			s := startBind(t, socks5, bindToName(name))
			s.expectReply(succeeded)
			expectClosed(t, "stranger", ls.connect(t, tcpAddr("10.9.9.9", 20)))
			expectClosed(t, "stranger", ls.connect(t, tcpAddr("2001:db8::2", 20)))
			s.expectPeer(ls.connect(t, tt.expected), tt.expected)

			mu.Lock()
			defer mu.Unlock()
			if want := []string{"resolve " + name, "listen"}; !slices.Equal(calls, want) {
				t.Errorf("calls %q, want %q", calls, want)
			}
		})
	}
}

// answerNames lets the default resolver find the addresses for every name, without a network.
// It replaces a global variable, so a test that calls it must not run in parallel with other tests.
func answerNames(t *testing.T, addresses ...net.IP) {
	t.Helper()
	previous := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = previous })

	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer server.Close()
				for answerQuery(server, addresses) == nil {
				}
			}()
			return client, nil
		},
	}
}

// answerQuery answers one DNS query for A or AAAA records on a stream connection, see RFC 1035.
func answerQuery(conn io.ReadWriter, addresses []net.IP) error {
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

	end := headerLen
	for query[end] != 0 {
		end += int(query[end]) + 1
	}
	end += 5 // the last label, type and class
	queryType := binary.BigEndian.Uint16(query[end-4:])

	var (
		count   uint16
		records []byte
	)
	for _, address := range addresses {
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

	answer := append([]byte{query[0], query[1], 0x81, 0x80, 0, 1}, byte(count>>8), byte(count), 0, 0, 0, 0)
	answer = append(answer, query[headerLen:end]...)
	answer = append(answer, records...)
	_, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
	return err
}

// The name in a BIND request is resolved by the resolver of the system, also if Options.Connect is specified.
// All addresses that it finds count, IPv4 and IPv6.
// Reason: Connect connects, it does not tell the addresses of a name. A host may have several of them.
// Source: chosen by the agents in issue #8.
func TestBind_resolvesNameBySystemResolver(t *testing.T) {
	addresses := []*net.TCPAddr{tcpAddr("10.1.2.3", 20), tcpAddr("10.1.2.4", 20), tcpAddr("2001:db8::1", 20)}
	answerNames(t, addresses[0].IP, addresses[1].IP, addresses[2].IP)

	for _, expected := range addresses {
		t.Run(expected.IP.String(), func(t *testing.T) {
			ls := newPeerListener()
			s := startBind(t, newSOCKS5(t, Options{
				Listen: ls.listen,
				Connect: func(int, []byte, int) (net.Conn, error) {
					t.Error("Connect was called")
					return nil, ErrNotAllowed
				},
			}), bindToName("peer.example"))
			s.expectReply(succeeded)
			expectClosed(t, "stranger", ls.connect(t, tcpAddr("10.9.9.9", 20)))
			s.expectPeer(ls.connect(t, expected), expected)
		})
	}
}

// BIND with a domain name that cannot be resolved, or that has no address except 0.0.0.0 and ::, gets one reply
// X'04' (host unreachable). Listen is not called, and onError is called once with an error that matches
// ErrHostUnreachable.
// Reason: nobody could be accepted. Only the client can turn the check off, not an answer of the DNS: filtering
// resolvers answer 0.0.0.0.
// Source: chosen by the agents in issue #8.
func TestBind_nameWithoutAddressIsUnreachable(t *testing.T) {
	failWith := func(err error) func(context.Context, string) ([]net.IP, error) {
		return func(context.Context, string) ([]net.IP, error) { return nil, err }
	}
	tests := []struct {
		name    string
		resolve func(context.Context, string) ([]net.IP, error)
	}{
		{"unknown name", failWith(&net.DNSError{Err: "no such host", IsNotFound: true})},
		{"resolver gives up by itself", failWith(&net.DNSError{Err: "i/o timeout", IsTimeout: true})},
		{"no address", resolveTo()},
		{"0.0.0.0", resolveTo(net.IPv4zero.To4())},
		{"::", resolveTo(net.IPv6zero)},
		{"::ffff:0.0.0.0", resolveTo(net.IPv4zero.To16())},
		{"both zeros", resolveTo(net.IPv4zero.To4(), net.IPv6zero)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ls := newPeerListener()
			socks5 := newSOCKS5(t, Options{Listen: ls.listen})
			socks5.resolve = tt.resolve
			s := startBind(t, socks5, bindToName("peer.example"))

			s.expectReply(hostUnreachable)
			s.expectOneError(ErrHostUnreachable)
			s.expectNoFurtherReply()
			ls.expectNotCalled(t)
		})
	}
}

// slowResolver is a resolution that does not end by itself.
type slowResolver struct {
	started chan struct{} // gets a value when the resolution has started
	ended   chan struct{} // gets a value when it has ended
	// heedsContext: the resolution ends with its context. Otherwise it goes on until the end of the test.
	heedsContext bool
	release      chan struct{}
}

func newSlowResolver(t *testing.T, heedsContext bool) *slowResolver {
	r := &slowResolver{
		started:      make(chan struct{}, 10),
		ended:        make(chan struct{}, 10),
		heedsContext: heedsContext,
		release:      make(chan struct{}),
	}
	t.Cleanup(func() { close(r.release) })
	return r
}

func (r *slowResolver) resolve(ctx context.Context, _ string) ([]net.IP, error) {
	r.started <- struct{}{}
	defer func() { r.ended <- struct{}{} }()
	if !r.heedsContext {
		<-r.release
		return []net.IP{net.IPv4(10, 1, 2, 3)}, nil
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.release:
		return nil, errors.New("the context did not end")
	}
}

// expectInterrupted checks that a resolution that heeds its context does not outlive the session.
func (r *slowResolver) expectInterrupted(t *testing.T) {
	t.Helper()
	if !r.heedsContext {
		return
	}
	select {
	case <-r.ended:
	case <-time.After(patience):
		t.Error("the resolution goes on after the end of the session")
	}
}

// forEachSlowResolver runs the test for resolvers that heed their context and for those that do not.
func forEachSlowResolver(t *testing.T, test func(t *testing.T, heedsContext bool)) {
	t.Helper()
	for name, heedsContext := range map[string]bool{"heeds its context": true, "ignores its context": false} {
		t.Run(name, func(t *testing.T) { test(t, heedsContext) })
	}
}

// If resolving the name in a BIND request takes longer than BindTimeout, the client gets one reply X'06'
// (TTL expired), Listen is not called, and Handle returns. onError is called once with an error that matches
// os.ErrDeadlineExceeded. The resolution is interrupted.
// Reason: no phase of a session may last without a limit. ConnectTimeout does not fit, it does not apply
// if Connect is specified.
// Source: chosen by the agents in issue #8.
func TestBindTimeout_limitsNameResolution(t *testing.T) {
	forEachSlowResolver(t, func(t *testing.T, heedsContext bool) {
		forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
			ls, resolver := newPeerListener(), newSlowResolver(t, heedsContext)
			socks5 := newSOCKS5(t, Options{Listen: ls.listen, BindTimeout: shortLimit})
			socks5.resolve = resolver.resolve
			s := startSession(t, socks5.Handle, wrap)
			s.greet()
			s.send(bindToName(hangingName)...)

			s.expectReply(ttlExpired)
			s.expectOneError(os.ErrDeadlineExceeded)
			s.expectNotBefore(shortLimit)
			s.expectNoFurtherReply()
			ls.expectNotCalled(t)
			resolver.expectInterrupted(t)
		})
	})
}

// The same promise for the resolver of the system.
func TestBindTimeout_limitsSystemResolver(t *testing.T) {
	hangResolver(t)

	forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		ls := newPeerListener()
		s := startSession(t, newSOCKS5(t, Options{Listen: ls.listen, BindTimeout: shortLimit}).Handle, wrap)
		s.greet()
		s.send(bindToName(hangingName)...)

		s.expectReply(ttlExpired)
		s.expectOneError(os.ErrDeadlineExceeded)
		ls.expectNotCalled(t)
	})
}

// The resolver of the system heeds its context, so that an interrupted resolution does not go on in the background.
// Reason: clients must not be able to pile up resolutions that nobody waits for.
// Source: chosen by the agents in issue #8.
func TestNew_systemResolverHeedsContext(t *testing.T) {
	started := hangResolver(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resolve := newSOCKS5(t, Options{}).resolve
	failed := make(chan error, 1)
	go func() {
		_, err := resolve(ctx, hangingName)
		failed <- err
	}()
	select {
	case <-started:
	case err := <-failed:
		t.Fatalf("the resolver of the system was not asked: %v", err)
	}
	cancel()

	select {
	case err := <-failed:
		if err == nil {
			t.Error("the interrupted resolution reports no error")
		}
	case <-time.After(patience):
		t.Error("the resolution goes on after the end of its context")
	}
}

// BindTimeout limits the resolution of the name, and then anew the wait for the peer after the first reply.
// If it is negative, both are without a limit.
// Reason: a slow DNS answer must not take the time that the peer has to connect.
// Source: chosen by the agents in issue #8.
func TestBindTimeout_startsAnewAfterFirstReply(t *testing.T) {
	const limit = 600 * time.Millisecond

	for name, tt := range map[string]struct{ timeout, pause time.Duration }{
		"both phases below the limit": {limit, limit * 6 / 10},
		"negative: off":               {-1, shortLimit / 4},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			expected := tcpAddr("10.1.2.3", 20)
			ls := newPeerListener()
			socks5 := newSOCKS5(t, Options{Listen: ls.listen, BindTimeout: tt.timeout})
			socks5.resolve = func(context.Context, string) ([]net.IP, error) {
				time.Sleep(tt.pause)
				return []net.IP{expected.IP}, nil
			}
			s := startBind(t, socks5, bindToName("peer.example"))
			s.expectReply(succeeded)
			time.Sleep(tt.pause)
			s.expectPeer(ls.connect(t, expected), expected)
		})
	}
}

// Strangers that keep connecting do not extend BindTimeout, it counts from the first reply. When it expires,
// the client gets the second reply X'06' (TTL expired), the listener is closed, and onError is called once
// with an error that matches os.ErrDeadlineExceeded.
// Reason: otherwise strangers could hold the port.
// Source: follows from issue #8.
func TestBindTimeout_isNotExtendedByStrangers(t *testing.T) {
	forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		ls := newPeerListener()
		s := startSession(t, newSOCKS5(t, Options{Listen: ls.listen, BindTimeout: shortLimit}).Handle, wrap)
		s.greet()
		s.send(bindToIP(net.IPv4(10, 1, 2, 3).To4())...)
		s.expectReply(succeeded)

		stop := make(chan struct{})
		defer close(stop)
		go func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(shortLimit / 10):
					peer, proxy := net.Pipe()
					defer peer.Close()
					ls.incoming <- peerConn{proxy, tcpAddr("10.9.9.9", 20)}
				}
			}
		}()

		s.expectReply(ttlExpired)
		s.expectOneError(os.ErrDeadlineExceeded)
		s.expectNotBefore(shortLimit)
		select {
		case <-ls.closed:
		default:
			t.Error("the BIND listener is still open")
		}
	})
}

// If the context of HandleContext ends while the name in a BIND request is being resolved, the client connection
// is closed without a reply, Listen is not called, and HandleContext returns. onError is called once with an error
// that matches ctx.Err(). The resolution is interrupted.
// Reason: the program must be able to stop a session in every phase, see TestHandleContext_endOfContextStopsSession.
// Source: follows from issue #8.
func TestHandleContext_endOfContextStopsNameResolutionOfBind(t *testing.T) {
	forEachSlowResolver(t, func(t *testing.T, heedsContext bool) {
		forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ls, resolver := newPeerListener(), newSlowResolver(t, heedsContext)
			socks5 := newSOCKS5(t, Options{Listen: ls.listen})
			socks5.resolve = resolver.resolve
			s := startSession(t, with(ctx, socks5), wrap)
			s.greet()
			s.send(bindToName(hangingName)...)
			select {
			case <-resolver.started:
			case <-time.After(patience):
				t.Fatal("the name is not being resolved")
			}
			cancel()

			s.expectOneError(context.Canceled)
			s.expectClosed()
			ls.expectNotCalled(t)
			resolver.expectInterrupted(t)
		})
	})
}

// BIND with a domain name gets the reply X'02' (not allowed) if Options.Listen is not specified, and the name
// is not resolved.
// Reason: a refused command must cause no DNS query.
// Source: chosen by the agents in issue #8.
func TestBind_refusedCommandResolvesNothing(t *testing.T) {
	socks5, err := New(Options{AllowNoAuth: true})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	socks5.resolve = func(_ context.Context, name string) ([]net.IP, error) {
		t.Errorf("%q was resolved", name)
		return []net.IP{net.IPv4(10, 1, 2, 3)}, nil
	}
	s := startBind(t, socks5, bindToName("peer.example"))
	s.expectReply(notAllowed)
	s.expectNoFurtherReply()
}
