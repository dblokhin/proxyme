package proxyme

import (
	"bytes"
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
	"testing/synctest"
	"time"

	"go.uber.org/mock/gomock"
)

// The tests of whom BIND connects the client with. A "stranger" is a peer that connects from another address
// than the one that the client has named in its request.

// bindToName is a BIND request with a domain name.
func bindToName(name string) []byte {
	msg := append([]byte{protoVersion, uint8(bind), 0, uint8(domainName), byte(len(name))}, name...)
	return append(msg, 0, 21)
}

// resolveTo gives a function for SOCKS5.resolve that knows every name.
func resolveTo(addresses ...net.IP) func(context.Context, string) ([]net.IP, error) {
	return func(context.Context, string) ([]net.IP, error) { return addresses, nil }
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

// BIND with port 0 works as with any other port, for every type of address: the client gets the first reply, strangers are
// disconnected, and the expected peer is accepted whatever port it connects from. Then data is relayed both ways.
// Reason: the port is not compared, and a client may not know from which one its peer connects.
// Source: issue #18.
//
// Each session runs in a bubble of synctest over connections in memory.
func TestBind_portZero(t *testing.T) {
	t.Parallel()

	type args struct {
		to address
	}
	type mockSet struct {
		operations *MockOperations
		listener   *peerListener
	}

	const host = "peer.example"
	stranger := tcpAddr("10.9.9.9", 20)
	listens := func(t *testing.T) mockSet {
		ms := mockSet{NewMockOperations(gomock.NewController(t)), newPeerListener()}
		ms.operations.EXPECT().Listen().Return(ms.listener, nil)
		return ms
	}
	resolvesAndListens := func(t *testing.T) mockSet {
		ms := listens(t)
		ms.operations.EXPECT().Resolve(gomock.Any(), host).Return([]net.IP{net.IPv4(10, 1, 2, 3)}, nil)
		return ms
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T) mockSet
		peer       *net.TCPAddr
		anyPeer    bool // there are no strangers
	}{
		"IPv4": {args{address{addrType: ipv4, addr: []byte{10, 1, 2, 3}}}, listens, tcpAddr("10.1.2.3", 20), false},
		"IPv6": {args{address6}, listens, &net.TCPAddr{IP: address6.addr, Port: 20}, false},
		"domain name": {args{address{addrType: domainName, addr: []byte(host)}}, resolvesAndListens,
			tcpAddr("10.1.2.3", 20), false},
		"address as a name": {args{address{addrType: domainName, addr: []byte("10.1.2.3")}}, listens,
			tcpAddr("10.1.2.3", 20), false},
		"0.0.0.0": {args{anyIPv4}, listens, stranger, true},
		"::":      {args{anyIPv6}, listens, stranger, true},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := tt.setupMocks(t)
				svc := &SOCKS5{
					auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect: ms.operations.Connect,
					listen:  ms.operations.Listen,
					resolve: ms.operations.Resolve,
				}

				s := startUnbufferedSession(t, svc.Handle, clientKinds[0].wrap)
				s.greet()
				s.send(append([]byte{5, byte(bind), 0}, destination(tt.args.to, 0)...)...)
				s.expectReply(succeeded)
				if !tt.anyPeer {
					expectClosed(t, "stranger", ms.listener.connect(t, stranger))
				}
				s.expectPeer(ms.listener.connect(t, tt.peer), tt.peer)
			})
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

// The tests TestBindWait_* hold the promises about the time in which BIND waits for its peer: from the first reply until
// the expected peer is accepted, which is when Accept of the listener has returned its connection. They hold for every
// kind of client connection, also with GSSAPI.
// Source of all of them: issue #9. "Follows" and "chosen by the agents" in their comments refer to it.

// forEachWaitKind runs the test in parallel for every kind of client.
func forEachWaitKind(t *testing.T, test func(t *testing.T, kind waitKind)) {
	t.Helper()
	kinds := []waitKind{{"GSSAPI", clientKinds[0].wrap, true}}
	for _, kind := range clientKinds {
		kinds = append(kinds, waitKind{kind.name, kind.wrap, false})
	}
	for _, kind := range kinds {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			test(t, kind)
		})
	}
}

// If the client closes its connection while BIND waits, and has sent nothing since its command, the listener and
// the client connection are closed without a second reply, and Handle returns. All this happens at once, not after
// BindTimeout, and also if BindTimeout is negative (off).
// Reason: an abandoned BIND must not hold a port and a goroutine.
// Source: follows.
//
// The same happens if the client ends only its sending direction: it counts as having left.
// Reason: TCP shows no difference between the two. Waiting on would hold the port for every client that simply exits.
// Source: chosen by the agents.
//
// onError is called exactly once, with an error that matches the one that the client connection has returned, here
// io.EOF.
// Reason: the command was not fulfilled, and the program can see why. The handshake reports a client that leaves
// in the same way.
// Source: chosen by the agents.
//
// A stranger that has connected before changes nothing.
// Reason: it does not end the wait, so it must not end the watch over the client either.
// Source: chosen by the agents.
func TestBindWait_endsWhenClientLeaves(t *testing.T) {
	for limitName, limit := range map[string]time.Duration{"default BindTimeout": 0, "BindTimeout off": -1} {
		b := bindWait{opts: Options{BindTimeout: limit}}

		t.Run(limitName+", connection closed", func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				b := b
				b.kind = kind
				w := b.start(t)
				_ = w.client.Close()
				w.expectOneError(io.EOF)
				w.expectReleased()
			})
		})

		t.Run(limitName+", sending direction ended", func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				b := b
				b.kind = kind
				w := b.start(t)
				time.Sleep(shortLimit / 4)
				w.finish()
				expectStream(t, w.client, nil) // no second reply
				w.expectOneError(io.EOF)
				w.expectReleased()
			})
		})

		t.Run(limitName+", sending direction ended right after the command", func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				b := b
				b.kind, b.thenEnd = kind, true
				w := b.start(t)
				expectStream(t, w.client, nil)
				w.expectOneError(io.EOF)
				w.expectReleased()
			})
		})

		t.Run(limitName+", after a stranger", func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				b := b
				b.kind, b.command = kind, commandTo(bind, tcpAddr("10.1.2.3", 20))
				w := b.start(t)
				expectClosed(t, "stranger", w.connect())
				w.finish()
				expectStream(t, w.client, nil)
				w.expectOneError(io.EOF)
				w.expectReleased()
			})
		})
	}
}

// firstError keeps the first error that Read of the connection has returned.
type firstError struct {
	net.Conn
	mu  sync.Mutex
	err error
}

func (c *firstError) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		c.err = err
	}
	return n, err
}

func (c *firstError) get() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// shortDeadlineConn sets a short deadline of its own for each Read.
type shortDeadlineConn struct{ net.Conn }

func (c shortDeadlineConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(shortLimit))
	return c.Conn.Read(p)
}

var errUndecodable = errors.New("undecodable, refused by the test")

// pickyGSSAPI cannot decode the data "undecodable".
type pickyGSSAPI struct{ maskGSSAPI }

func (g pickyGSSAPI) Decode(token []byte) ([]byte, error) {
	if string(mask(token)) == "undecodable" {
		return nil, errUndecodable
	}
	return g.maskGSSAPI.Decode(token)
}

// If reading from the client fails in another way while BIND waits, the same happens as when the client leaves:
// the listener and the client connection are closed without a second reply, Handle returns at once, and onError is called
// exactly once, with an error that matches the one of the client connection. Such a failure is a reset, an invalid GSSAPI
// message or a deadline that the connection of the package user sets by itself.
// Reason: the connection cannot be used any more, and relaying ends in the same cases, see
// TestHalfClose_failureEndsSession.
// Source: chosen by the agents.
func TestBindWait_endsWhenReadingFromClientFails(t *testing.T) {
	t.Run("reset", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			var conn *firstError
			w := bindWait{kind: kind, conn: func(c net.Conn) net.Conn {
				conn = &firstError{Conn: c}
				return conn
			}}.start(t)
			reset(w.raw.(*net.TCPConn))

			w.expectReleased()
			if err := conn.get(); err == nil || errors.Is(err, net.ErrClosed) {
				t.Fatalf("Read of the client connection returned %v, want the reset", err)
			}
			w.expectOneError(conn.get())
		})
	})

	t.Run("unexpected end", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			w := bindWait{kind: kind, conn: func(c net.Conn) net.Conn { return truncate(c) }}.start(t)
			w.finish()
			expectStream(t, w.client, nil)
			w.expectOneError(io.ErrUnexpectedEOF)
			w.expectReleased()
		})
	})

	t.Run("own deadline of the connection", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			w := bindWait{kind: kind, conn: func(c net.Conn) net.Conn { return shortDeadlineConn{c} }}.start(t)
			expectStream(t, w.client, nil)
			w.expectOneError(os.ErrDeadlineExceeded)
			w.expectReleased()
		})
	})

	gss := bindWait{kind: waitKind{"GSSAPI", clientKinds[0].wrap, true}}
	gss.opts.GSSAPI = func() (GSSAPI, error) { return pickyGSSAPI{}, nil }

	t.Run("GSSAPI message that cannot be decoded", func(t *testing.T) {
		t.Parallel()
		w := gss.start(t)
		w.send([]byte("undecodable")...)
		expectStream(t, w.client, nil)
		w.expectOneError(errUndecodable)
		w.expectReleased()
	})

	t.Run("GSSAPI message of a wrong type", func(t *testing.T) {
		t.Parallel()
		w := gss.start(t)
		if _, err := w.raw.Write(gssMessage(gssProtection, mask([]byte{1}))); err != nil {
			t.Fatalf("client write: %v", err)
		}
		expectStream(t, w.client, nil)
		if errs := w.expectReleased(); len(errs) != 1 || errors.Is(errs[0], os.ErrDeadlineExceeded) {
			t.Errorf("onError got %q, want one error about the message", errs)
		}
	})
}

// If the client sends data while BIND waits, the wait goes on. When the peer is accepted, it gets the data complete and
// in order, followed by what the client sends later. If the client has ended its sending direction after the data,
// the peer gets the data and then the end, and the client still gets everything that the peer sends.
// Reason: the proxy reads from the client during the wait to notice that it leaves, and this must not cost any data.
// Source: chosen by the agents.
func TestBindWait_keepsDataOfClient(t *testing.T) {
	tests := []struct {
		name string
		with string   // sent right after the command
		data [][]byte // sent during the wait, with pauses
	}{
		{name: "one byte", data: [][]byte{pattern(1)}},
		{name: "several portions", data: [][]byte{[]byte("one"), []byte("two"), pattern(5000), []byte("three")}},
		{name: "right after the command", with: "zero", data: [][]byte{[]byte("one")}},
		{name: "32 KB", data: [][]byte{pattern(32 << 10)}},
		{name: "1 MB", data: [][]byte{pattern(1 << 20)}},
	}

	test := func(t *testing.T, b bindWait, portions [][]byte, endEarly bool) {
		w := b.start(t)
		client := w.client.(endingConn)
		early, late, answer := append(b.with, bytes.Join(portions, nil)...), []byte("late"), pattern(1<<20)

		sent := make(chan error, 1)
		go func() {
			_ = client.SetWriteDeadline(time.Now().Add(patience))
			for _, portion := range portions {
				time.Sleep(shortLimit / 20)
				if _, err := client.Write(portion); err != nil {
					sent <- err
					return
				}
			}
			if endEarly {
				sent <- client.CloseWrite()
				return
			}
			sent <- nil
		}()
		time.Sleep(shortLimit / 2)

		peer := w.connect()
		w.expectReply(succeeded)
		if got := receive(t, peer, len(early)); !bytes.Equal(got, early) {
			t.Fatalf("the peer got %d bytes that differ from the ones sent during the wait", len(got))
		}
		if err := <-sent; err != nil {
			t.Fatalf("send during the wait: %v", err)
		}
		if endEarly {
			late = nil
		} else if err := sendAndEnd(client, late); err != nil {
			t.Fatalf("send during relaying: %v", err)
		}
		expectStream(t, peer, late)

		go func() { sent <- sendAndEnd(peer, answer) }()
		expectStream(t, w.client, answer)
		if err := <-sent; err != nil {
			t.Errorf("send the answer: %v", err)
		}
		if errs := w.expectReleased(); len(errs) > 0 {
			t.Errorf("onError got %q, want no call", errs)
		}
	}

	for _, tt := range tests {
		for endName, endEarly := range map[string]bool{"": false, ", then the end": true} {
			for limitName, limit := range map[string]time.Duration{"idle limit": 0, "no idle limit": -1} {
				t.Run(tt.name+endName+", "+limitName, func(t *testing.T) {
					forEachWaitKind(t, func(t *testing.T, kind waitKind) {
						b := bindWait{kind: kind, with: []byte(tt.with), opts: Options{IdleTimeout: limit}}
						test(t, b, tt.data, endEarly)
					})
				})
			}
		}
	}

	// A GSSAPI message without data is no end of the stream.
	t.Run("empty GSSAPI message before the data", func(t *testing.T) {
		t.Parallel()
		w := bindWait{kind: waitKind{"GSSAPI", clientKinds[0].wrap, true}}.start(t)
		if _, err := w.raw.Write(gssMessage(gssEncapsulation, nil)); err != nil {
			t.Fatalf("client write: %v", err)
		}
		time.Sleep(shortLimit / 4)
		w.send([]byte("early")...)
		time.Sleep(shortLimit / 4)
		peer := w.connect()
		w.expectReply(succeeded)
		if got := receive(t, peer, len("early")); string(got) != "early" {
			t.Errorf("the peer got %q, want %q", got, "early")
		}
		expectRelayed(t, w.client, peer)
		expectRelayed(t, peer, w.client)
	})
}

// The first data that the client sends after a wait extends IdleTimeout like all other data, and the time of the wait
// does not count for it.
// Reason: the proxy has begun to read from the client before relaying, and this must not shorten a session.
// Source: follows from the documentation of IdleTimeout.
func TestBindWait_firstDataExtendsIdleTimeout(t *testing.T) {
	const limit = time.Second

	forEachWaitKind(t, func(t *testing.T, kind waitKind) {
		w := bindWait{kind: kind, opts: Options{IdleTimeout: limit}}.start(t)
		time.Sleep(limit * 6 / 10)
		peer := w.connect()
		w.expectReply(succeeded)
		time.Sleep(limit * 6 / 10)
		expectRelayed(t, w.client, peer)
		time.Sleep(limit * 6 / 10)
		expectRelayed(t, peer, w.client)
	})
}

// If the client has sent data while BIND waits and leaves before the peer comes, the wait ends at the latest with
// BindTimeout, not earlier. onError gets an error that matches os.ErrDeadlineExceeded. A client that has ended only its
// sending direction gets the second reply X'06' (TTL expired).
// Reason: the end comes after the data in the stream. Reading on to find it would mean to hold any amount of data
// or to lose it.
// Source: chosen by the agents.
func TestBindWait_clientLeavesAfterData(t *testing.T) {
	const limit = 2 * shortLimit

	start := func(t *testing.T, kind waitKind) *waiting {
		w := bindWait{kind: kind, opts: Options{BindTimeout: limit}}.start(t)
		w.send([]byte("early")...)
		time.Sleep(shortLimit / 4)
		return w
	}

	t.Run("sending direction ended", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			w := start(t, kind)
			w.finish()
			w.expectReply(ttlExpired)
			w.expectNotBefore(limit)
			expectStream(t, w.client, nil)
			w.expectOneError(os.ErrDeadlineExceeded)
			w.expectReleased()
		})
	})

	t.Run("connection closed", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			w := start(t, kind)
			_ = w.client.Close()
			// The second reply can fail too, because nobody takes it.
			if errs := w.expectReleased(); len(errs) == 0 || !errors.Is(errs[0], os.ErrDeadlineExceeded) {
				t.Errorf("onError got %q, want first an error that matches %q", errs, os.ErrDeadlineExceeded)
			}
			w.expectNotBefore(limit)
		})
	})
}

// countingConn counts the bytes that are read from the connection. Read fills p as far as the client sends enough, and
// gives the end of the stream together with the last data, as io.Reader allows.
type countingConn struct {
	net.Conn
	taken *atomic.Int64
}

func (c countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	for more := 0; err == nil && n < len(p); n += more {
		_ = c.Conn.SetReadDeadline(time.Now().Add(shortLimit / 10))
		more, err = c.Conn.Read(p[n:])
	}
	_ = c.Conn.SetReadDeadline(time.Time{})
	c.taken.Add(int64(n))
	if n > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
		err = nil // the client has sent no more for now
	}
	return n, err
}

// countingGSSAPI counts the bytes of decoded data.
type countingGSSAPI struct {
	maskGSSAPI
	taken *atomic.Int64
}

func (g countingGSSAPI) Decode(token []byte) ([]byte, error) {
	g.taken.Add(int64(len(token)))
	return g.maskGSSAPI.Decode(token)
}

// However much data the client sends while BIND waits, the proxy takes at most 64 KB of it. The rest waits in
// the connection of the client, and the peer gets all of it later. With GSSAPI the limit counts the data
// without the frame of the messages.
// Reason: a client must not fill the memory of the proxy.
// Source: chosen by the agents.
func TestBindWait_takesAtMost64KB(t *testing.T) {
	const limit = 64 << 10

	for _, size := range []int{limit - 1, limit, limit + 1, 2 << 20} {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				var taken atomic.Int64
				b := bindWait{kind: kind}
				if kind.gss {
					b.opts.GSSAPI = func() (GSSAPI, error) { return countingGSSAPI{taken: &taken}, nil }
				} else {
					b.conn = func(c net.Conn) net.Conn { return countingConn{c, &taken} }
				}
				w := b.start(t)
				before, data := taken.Load(), pattern(size)

				sent := make(chan error, 1)
				go func() { sent <- sendAndEnd(w.client.(endingConn), data) }()
				time.Sleep(shortLimit)
				if got := taken.Load() - before; got > limit {
					t.Errorf("the proxy has taken %d bytes during the wait, want at most %d", got, limit)
				}

				peer := w.connect()
				w.expectReply(succeeded)
				expectStream(t, peer, data)
				if err := <-sent; err != nil {
					t.Errorf("send: %v", err)
				}
			})
		})
	}
}

// When the expected peer is accepted, the listener is closed before the client gets the second reply. Relaying is not
// affected.
// Reason: BIND serves one peer, nobody needs the port any more.
// Source: follows.
func TestBindWait_acceptedPeerReleasesPort(t *testing.T) {
	forEachWaitKind(t, func(t *testing.T, kind waitKind) {
		w := bindWait{kind: kind, unbuffered: true}.start(t)
		peer := w.connect()
		if got := w.receive(1); got[0] != protoVersion { // the proxy waits until the client takes the rest
			t.Fatalf("the second reply starts with %v", got)
		}
		expectListenerClosed(t, w.listener)
		if rest := w.receive(9); rest[0] != uint8(succeeded) {
			t.Fatalf("reply status %d, want %d", rest[0], succeeded)
		}

		time.Sleep(shortLimit / 4)
		expectRelayed(t, w.client, peer)
		expectRelayed(t, peer, w.client)
	})
}

// finishingConn is a connection whose client can finish sending, which net.Pipe does not offer.
type finishingConn struct {
	net.Conn
	finished chan struct{} // the client has finished
	noticed  chan struct{} // gets a value when Read returns the end
}

func newFinishingConn(conn net.Conn) *finishingConn {
	return &finishingConn{conn, make(chan struct{}), make(chan struct{}, 100)}
}

func (c *finishingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) { // only finish sets a deadline
		c.noticed <- struct{}{}
		return n, io.EOF
	}
	return n, err
}

func (c *finishingConn) SetReadDeadline(time.Time) error { return nil }

// finish ends the sending direction of the client and gives the proxy time to act on it.
func (c *finishingConn) finish() {
	_ = c.Conn.SetReadDeadline(time.Now())
	select {
	case <-c.noticed:
	case <-time.After(shortLimit): // nobody reads at the moment
	}
	time.Sleep(shortLimit / 4)
}

// askedConn calls a function when somebody asks for its remote address for the first time.
type askedConn struct {
	*net.TCPConn
	once  *sync.Once
	asked func()
}

func (c askedConn) RemoteAddr() net.Addr {
	c.once.Do(c.asked)
	return c.TCPConn.RemoteAddr()
}

// If the client ends its sending direction after the peer has been accepted, it is a half-close during relaying,
// also if the second reply is not sent yet: the peer gets the end, and the client gets the second reply and everything
// that the peer sends.
// Reason: the promise of TestHalfClose_otherDirectionGoesOn begins where the wait ends, without a gap.
// Source: chosen by the agents.
func TestBindWait_clientFinishesAfterPeerIsAccepted(t *testing.T) {
	// expectHalfClose checks the rest of the session. unread is the part of the second reply that the client
	// has not read yet.
	expectHalfClose := func(w *waiting, peer *net.TCPConn, unread int, answer []byte) {
		w.t.Helper()
		if reply := w.receive(unread); reply[unread-9] != uint8(succeeded) {
			w.t.Fatalf("status of the second reply %d, want %d", reply[unread-9], succeeded)
		}
		expectStream(w.t, peer, nil)
		time.Sleep(shortLimit / 4)

		sent := make(chan error, 1)
		go func() { sent <- sendAndEnd(peer, answer) }()
		expectStream(w.t, w.client, answer)
		if err := <-sent; err != nil {
			w.t.Errorf("send the answer: %v", err)
		}
		if errs := w.expectReleased(); len(errs) > 0 {
			w.t.Errorf("onError got %q, want no call", errs)
		}
	}

	t.Run("while the second reply is being sent", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			var conn *finishingConn
			w := bindWait{kind: kind, unbuffered: true, conn: func(c net.Conn) net.Conn {
				conn = newFinishingConn(c)
				return conn
			}}.start(t)
			peer := w.connect()
			w.receive(1)
			conn.finish()
			expectHalfClose(w, peer, 9, pattern(1<<20))
		})
	})

	// The first thing that the proxy can do with an accepted connection is to ask for its address.
	t.Run("right after Accept has returned", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			var conn *finishingConn
			w := bindWait{
				kind:       kind,
				unbuffered: true,
				conn: func(c net.Conn) net.Conn {
					conn = newFinishingConn(c)
					return conn
				},
				accepted: func(c net.Conn) net.Conn {
					return askedConn{c.(*net.TCPConn), new(sync.Once), func() { conn.finish() }}
				},
			}.start(t)
			expectHalfClose(w, w.connect(), 10, pattern(1<<20))
		})
	})
}

// failingListener fails with err when it is closed, by whomever.
type failingListener struct {
	*peerListener
	err error
}

func (l failingListener) Accept() (net.Conn, error) {
	conn, err := l.peerListener.Accept()
	if err != nil {
		return nil, l.err
	}
	return conn, nil
}

// If BIND fails after the first reply for a reason other than the client, the client gets a second reply, and then
// Handle closes the client connection before it returns. The reply is X'06' (TTL expired) if BindTimeout has expired,
// and X'01' (general failure) if the listener fails or the peer has no TCP address. onError is called once.
// Reason: the proxy is reading from the client at this moment, and for a connection without deadlines only closing ends
// that. Otherwise a goroutine would stay behind and take bytes from the caller. RFC 1928 demands closing
// after a failure.
// Source: chosen by the agents.
func TestBindWait_failureClosesClientConnection(t *testing.T) {
	expectFailure := func(w *waiting, status commandStatus) error {
		w.t.Helper()
		w.expectReply(status)
		expectStream(w.t, w.client, nil)
		errs := w.expectReleased()
		if len(errs) != 1 {
			w.t.Fatalf("onError got %q, want one error", errs)
		}
		return errs[0]
	}

	for name, data := range map[string]string{"BindTimeout": "", "BindTimeout after data of the client": "early"} {
		t.Run(name, func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				w := bindWait{kind: kind, opts: Options{BindTimeout: shortLimit}}.start(t)
				if data != "" {
					w.send([]byte(data)...)
				}
				if err := expectFailure(w, ttlExpired); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("onError got %q, want an error that matches %q", err, os.ErrDeadlineExceeded)
				}
			})
		})
	}

	for name, failure := range map[string]error{
		"listener fails":                 errors.New("refused by the test"),
		"listener closed by the program": net.ErrClosed,
	} {
		t.Run(name, func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				ls := failingListener{newPeerListener(), failure}
				listen := func() (net.Listener, error) { return ls, nil }
				w := bindWait{kind: kind, opts: Options{Listen: listen}}.start(t)
				time.Sleep(shortLimit / 4)
				_ = ls.Close()
				if err := expectFailure(w, sockFailure); !errors.Is(err, failure) {
					t.Errorf("onError got %q, want an error that matches %q", err, failure)
				}
			})
		})
	}

	t.Run("peer without a TCP address", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			ls := newPeerListener()
			w := bindWait{kind: kind, opts: Options{Listen: ls.listen}, command: bindToIP(net.IPv4zero.To4())}.start(t)
			peer := ls.connect(t, &net.UnixAddr{Name: "@peer", Net: "unix"})
			_ = expectFailure(w, sockFailure)
			expectClosed(t, "peer", peer)
			select {
			case <-ls.closed:
			default:
				t.Error("the BIND listener is still open")
			}
		})
	})
}

// If the client leaves and the peer connects at the same moment, BIND may end or connect the two. In both cases
// no connection and no listener stays open, and onError is called at most once.
// Reason: the order cannot be known, but nothing may leak.
// Source: chosen by the agents.
func TestBindWait_clientLeavesWhenPeerConnects(t *testing.T) {
	forEachWaitKind(t, func(t *testing.T, kind waitKind) {
		for i := range 100 {
			ls := newPeerListener()
			w := bindWait{kind: kind, opts: Options{Listen: ls.listen}}.start(t)

			left := make(chan struct{})
			go func() {
				defer close(left)
				time.Sleep(time.Duration(i%10) * 10 * time.Microsecond)
				_ = w.client.Close()
			}()
			time.Sleep(time.Duration(i/10) * 10 * time.Microsecond)
			peer := ls.connect(t, localPeer)
			<-left

			// The connection of the peer cannot end only one direction, so the session does not go on without the client.
			if errs := w.expectReleased(); len(errs) > 1 {
				t.Fatalf("onError got %q, want at most one error", errs)
			}
			select {
			case <-ls.closed:
			default:
				t.Fatal("the BIND listener is still open")
			}
			select {
			case <-ls.incoming: // the proxy has never accepted it
			default:
				expectClosed(t, "peer", peer) // maybe a moment after the return of Handle
			}
		}
	})
}
