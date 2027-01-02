package proxyme

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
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

// The tests of whom BIND connects the client with. A "stranger" is a peer that connects from another address
// than the one that the client has named in its request.
//
// Each session runs in a bubble of testing/synctest over connections in memory, so a limit has the size that users have
// and is measured exactly. Only what real TCP alone can show is tested on real connections: a reset of the client and
// relaying by the kernel. All tests are meant to be run with -race.

// bindToName is a BIND request with a domain name.
func bindToName(name string) []byte {
	msg := append([]byte{protoVersion, uint8(bind), 0, uint8(domainName), byte(len(name))}, name...)
	return append(msg, 0, 21)
}

// listening returns the operations of a session whose Listen is called once, and the listener that it gets. Connect
// must not be called, and the resolver only if the test adds it.
func listening(t *testing.T) (*MockOperations, *peerListener) {
	t.Helper()
	operations, listener := NewMockOperations(gomock.NewController(t)), newPeerListener()
	t.Cleanup(func() { _ = listener.Close() }) // ends the wait of a session that the test has given up
	operations.EXPECT().Listen().Return(listener, nil)
	return operations, listener
}

// notListening returns operations whose Listen must not be called. A call fails the test and returns an error:
// without an expectation gomock would end the goroutine of the session in the middle of the call.
func notListening(t *testing.T) *MockOperations {
	t.Helper()
	operations := NewMockOperations(gomock.NewController(t))
	operations.EXPECT().Listen().MaxTimes(1).DoAndReturn(func() (net.Listener, error) {
		t.Error("Listen was called")
		return nil, errors.New("refused by the test")
	})
	return operations
}

// startMemoryBind starts a session in memory of a client that has sent the BIND request.
func startMemoryBind(t *testing.T, serve serveFunc, wrap func(net.Conn) io.ReadWriteCloser, request []byte) *session {
	t.Helper()
	s := startMemorySession(t, serve, wrap)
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

// expectDisconnected checks that the proxy sends the peer nothing and closes its connection to it.
func expectDisconnected(t *testing.T, name string, peer *memoryConn) {
	t.Helper()
	expectClosed(t, name, peer)
	synctest.Wait()
	require.True(t, peer.other.isClosed(), "the proxy has not closed its connection to the %s", name)
}

// The first reply of BIND names the address that Addr() of the listener returns, unchanged: the IP address in the form
// of its type, and the port. This also holds for 0.0.0.0 and ::, the client gets these zeros. The peer is accepted as
// usual.
// Reason: behind NAT only the owner of the listener knows where the peer can connect, and Addr() is how Options.Listen
// says it. The proxy does not guess another address for zeros: the one at which the client has reached it is often
// private, and some clients put the address of the proxy in place of zeros themselves.
// Source: issue #21, that zeros are passed on was chosen by the agents.
func TestBind_firstReplyNamesListenerAddress(t *testing.T) {
	t.Parallel()

	type args struct {
		local *net.TCPAddr // what Addr() returns
	}
	type mockSet struct {
		operations *MockOperations
		listener   *peerListener
	}

	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockOperations(gomock.NewController(t)), newPeerListener()}
		ms.operations.EXPECT().Listen().Return(reportedListener{ms.listener, args.local}, nil)
		return ms
	}
	zeros := make([]byte, net.IPv6len)

	tests := map[string]struct {
		args args
		want []byte // the type and the IP address in the reply
	}{
		"external IPv4": {args{tcpAddr("203.0.113.4", 42659)}, []byte{1, 203, 0, 113, 4}},
		"external IPv6": {args{tcpAddr("2001:db8::4", 42659)},
			[]byte{4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4}},
		"0.0.0.0": {args{tcpAddr("0.0.0.0", 42659)}, []byte{1, 0, 0, 0, 0}},
		"::":      {args{tcpAddr("::", 42659)}, append([]byte{4}, zeros...)},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := setupMocks(t, tt.args)
				svc := &SOCKS5{
					auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect: ms.operations.Connect,
					listen:  ms.operations.Listen,
					resolve: ms.operations.Resolve,
				}

				expected := tcpAddr("10.1.2.3", 20)
				s := startMemoryBind(t, svc.Handle, clientKinds[0].wrap, bindToIP(expected.IP.To4()))
				want := append([]byte{protoVersion, uint8(succeeded), 0}, tt.want...)
				want = append(want, 0xa6, 0xa3) // 42659
				require.Equal(t, want, s.receive(len(want)), "the first reply")

				s.expectPeer(ms.listener.dial(t, expected), expected)
			})
		})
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
	t.Parallel()

	type args struct {
		named net.IP // the request has the port 21
	}
	v4, mapped := net.IPv4(10, 1, 2, 3).To4(), net.IPv4(10, 1, 2, 3).To16()
	v6 := net.ParseIP("2001:db8::1")

	tests := map[string]struct {
		args args
		from *net.TCPAddr
	}{
		"IPv4, other port":               {args{v4}, &net.TCPAddr{IP: v4, Port: 20}},
		"IPv4, same port":                {args{v4}, &net.TCPAddr{IP: v4, Port: 21}},
		"IPv6, other port":               {args{v6}, &net.TCPAddr{IP: v6, Port: 20}},
		"IPv6, same port":                {args{v6}, &net.TCPAddr{IP: v6, Port: 21}},
		"IPv4, peer in the mapped form":  {args{v4}, &net.TCPAddr{IP: mapped, Port: 20}},
		"IPv4-mapped IPv6, peer as IPv4": {args{mapped}, &net.TCPAddr{IP: v4, Port: 20}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations, listener := listening(t)
				svc := &SOCKS5{
					auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect: operations.Connect,
					listen:  operations.Listen,
					resolve: operations.Resolve,
				}

				s := startMemoryBind(t, svc.Handle, clientKinds[0].wrap, bindToIP(tt.args.named))
				s.expectReply(succeeded)
				s.expectPeer(listener.dial(t, tt.from), tt.from)
			})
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
	t.Parallel()

	type args struct {
		named     net.IP
		strangers []net.Addr
	}
	expected4, expected6 := tcpAddr("10.1.2.3", 20), tcpAddr("2001:db8::1", 20)

	unknown := []net.Addr{
		&net.TCPAddr{IP: net.IP{10, 1, 2, 3, 0}, Port: 20}, // begins like the expected IPv4 address
		&net.TCPAddr{IP: expected6.IP[:15], Port: 20},
	}
	for _, u := range unknownAddrs {
		unknown = append(unknown, u.addr)
	}

	tests := map[string]struct {
		args     args
		expected *net.TCPAddr
	}{
		"IPv4": {args{expected4.IP.To4(), []net.Addr{
			tcpAddr("10.9.9.9", 20),
			tcpAddr("10.1.2.4", 21), // the port of the request
			tcpAddr("2001:db8::1", 20),
			tcpAddr("::a01:203", 20), // the same last four bytes, but not the mapped form
		}}, expected4},
		"IPv6": {args{expected6.IP, []net.Addr{
			tcpAddr("2001:db8::2", 20),
			tcpAddr("2001:db9::1", 21),
			tcpAddr("10.1.2.3", 20),
		}}, expected6},
		"not a TCP address": {args{expected4.IP.To4(), []net.Addr{
			&net.UnixAddr{Name: "@peer", Net: "unix"},
			&net.UDPAddr{IP: expected4.IP, Port: 20},
		}}, expected4},
		"IPv4, unknown address": {args{expected4.IP.To4(), unknown}, expected4},
		"IPv6, unknown address": {args{expected6.IP, unknown}, expected6},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations, listener := listening(t)
				svc := &SOCKS5{
					auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect: operations.Connect,
					listen:  operations.Listen,
					resolve: operations.Resolve,
				}

				s := startMemoryBind(t, svc.Handle, clientKinds[0].wrap, bindToIP(tt.args.named))
				s.expectReply(succeeded)
				for _, from := range tt.args.strangers {
					stranger := listener.dial(t, from)
					go func() { _, _ = stranger.Write([]byte("for the client")) }()
					expectDisconnected(t, fmt.Sprintf("stranger %#v", from), stranger)
				}

				peer := listener.dial(t, tt.expected)
				s.expectPeer(peer, tt.expected)

				_ = s.client.Close()
				_ = peer.Close()
				require.Empty(t, s.expectReturn(), "onError was called")
			})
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
	t.Parallel()

	type args struct {
		request []byte
		from    net.Addr
	}
	accepted := func(t *testing.T, args args, s *session, peer *memoryConn) {
		s.expectPeer(peer, args.from.(*net.TCPAddr))
	}

	type test struct {
		args  args
		check func(t *testing.T, args args, s *session, peer *memoryConn)
	}
	tests := map[string]test{
		// Without the check, a peer whose address is not a TCP address is not a stranger. But the second reply cannot
		// name it, so the client gets X'01' (general failure) instead.
		"peer without a TCP address": {
			args: args{bindToIP(net.IPv4zero.To4()), &net.UnixAddr{Name: "@peer", Net: "unix"}},
			check: func(t *testing.T, _ args, s *session, peer *memoryConn) {
				s.expectReply(sockFailure)
				s.expectNoFurtherReply()
				expectDisconnected(t, "peer", peer)
			},
		},
	}
	for name, request := range map[string][]byte{
		"0.0.0.0":            bindToIP(net.IPv4zero.To4()),
		"::":                 bindToIP(net.IPv6zero),
		"::ffff:0.0.0.0":     bindToIP(net.IPv4zero.To16()),
		"0.0.0.0 as a name":  bindToName("0.0.0.0"),
		"two colons, a name": bindToName("::"),
	} {
		tests[name+", IPv4 peer"] = test{args{request, tcpAddr("10.9.9.9", 20)}, accepted}
		tests[name+", IPv6 peer"] = test{args{request, tcpAddr("2001:db8::2", 20)}, accepted}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations, listener := listening(t)
				svc := &SOCKS5{
					auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect: operations.Connect,
					listen:  operations.Listen,
					resolve: operations.Resolve,
				}

				s := startMemoryBind(t, svc.Handle, clientKinds[0].wrap, tt.args.request)
				s.expectReply(succeeded)
				tt.check(t, tt.args, s, listener.dial(t, tt.args.from))
			})
		})
	}
}

// BIND with a domain name that is an IP address in text form treats it as this address: its peer is accepted,
// a stranger is disconnected, and nothing is resolved.
// Reason: the client wrote the address itself, a DNS answer has no say in it.
// Source: chosen by the agents in issue #8.
func TestBind_nameThatIsAddressStandsForIt(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"10.1.2.3", "::ffff:10.1.2.3", "2001:db8::1"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations, listener := listening(t)
				operations.EXPECT().Resolve(gomock.Any(), gomock.Any()).MaxTimes(1).
					DoAndReturn(func(_ context.Context, name string) ([]net.IP, error) {
						t.Errorf("%q was resolved", name)
						return nil, errors.New("refused by the test")
					})
				svc := &SOCKS5{
					auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect: operations.Connect,
					listen:  operations.Listen,
					resolve: operations.Resolve,
				}

				s := startMemoryBind(t, svc.Handle, clientKinds[0].wrap, bindToName(name))
				s.expectReply(succeeded)
				expectDisconnected(t, "stranger", listener.dial(t, tcpAddr("10.9.9.9", 20)))
				expected := tcpAddr(name, 20)
				s.expectPeer(listener.dial(t, expected), expected)
			})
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
	t.Parallel()

	type args struct {
		addresses []net.IP // of the name
	}
	const host = "peer.example"
	first, second, third := tcpAddr("10.1.2.3", 20), tcpAddr("10.1.2.4", 20), tcpAddr("2001:db8::1", 20)
	all := args{[]net.IP{first.IP.To4(), second.IP.To16(), third.IP}}

	tests := map[string]struct {
		args     args
		expected *net.TCPAddr
	}{
		"first address":  {all, first},
		"second address": {all, second},
		"third address":  {all, third},
		"IPv4, peer in the mapped form": {
			args{[]net.IP{first.IP.To4()}}, &net.TCPAddr{IP: first.IP.To16(), Port: 20}},
		"mapped form, peer as IPv4": {
			args{[]net.IP{first.IP.To16()}}, &net.TCPAddr{IP: first.IP.To4(), Port: 20}},
		"zeros among the addresses": {
			args{[]net.IP{net.IPv4zero, net.IPv4zero.To4(), net.IPv6zero, first.IP}}, first},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var calls []string // the proxy does one thing after another before its first reply
				operations, listener := NewMockOperations(gomock.NewController(t)), newPeerListener()
				t.Cleanup(func() { _ = listener.Close() }) // as in listening
				operations.EXPECT().Resolve(gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, name string) ([]net.IP, error) {
						calls = append(calls, "resolve "+name)
						return tt.args.addresses, nil
					})
				operations.EXPECT().Listen().DoAndReturn(func() (net.Listener, error) {
					calls = append(calls, "listen")
					return listener, nil
				})
				svc := &SOCKS5{
					auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect: operations.Connect,
					listen:  operations.Listen,
					resolve: operations.Resolve,
				}

				s := startMemoryBind(t, svc.Handle, clientKinds[0].wrap, bindToName(host))
				s.expectReply(succeeded)
				require.Equal(t, []string{"resolve " + host, "listen"}, calls)
				expectDisconnected(t, "stranger", listener.dial(t, tcpAddr("10.9.9.9", 20)))
				expectDisconnected(t, "stranger", listener.dial(t, tcpAddr("2001:db8::2", 20)))
				s.expectPeer(listener.dial(t, tt.expected), tt.expected)
			})
		})
	}
}

// The name in a BIND request is resolved by the resolver of the system, also if Options.Connect is specified.
// All addresses that it finds count, IPv4 and IPv6.
// Reason: Connect connects, it does not tell the addresses of a name. A host may have several of them.
// Source: chosen by the agents in issue #8.
//
// The handler comes from New, because New chooses the resolver.
func TestBind_resolvesNameBySystemResolver(t *testing.T) {
	t.Parallel()

	for _, address := range systemAddresses {
		t.Run(address.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations, listener := listening(t)
				svc, err := New(Options{
					AllowNoAuth: true,
					Listen:      operations.Listen,
					Connect: func(int, []byte, int) (net.Conn, error) {
						t.Error("Connect was called")
						return nil, ErrNotAllowed
					},
				})
				require.NoError(t, err)

				s := startMemoryBind(t, svc.Handle, clientKinds[0].wrap, bindToName(ownName(t, knownName)))
				s.expectReply(succeeded)
				expectDisconnected(t, "stranger", listener.dial(t, tcpAddr("10.9.9.9", 20)))
				expected := &net.TCPAddr{IP: address, Port: 20}
				s.expectPeer(listener.dial(t, expected), expected)
			})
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
	t.Parallel()

	type mockSet struct {
		operations *MockOperations
	}
	resolve := func(addresses []net.IP, err error) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			ms := mockSet{notListening(t)}
			ms.operations.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(addresses, err)
			return ms
		}
	}

	tests := map[string]struct {
		setupMocks func(t *testing.T) mockSet
	}{
		"unknown name":                {resolve(nil, &net.DNSError{Err: "no such host", IsNotFound: true})},
		"resolver gives up by itself": {resolve(nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true})},
		"no address":                  {resolve(nil, nil)},
		"0.0.0.0":                     {resolve([]net.IP{net.IPv4zero.To4()}, nil)},
		"::":                          {resolve([]net.IP{net.IPv6zero}, nil)},
		"::ffff:0.0.0.0":              {resolve([]net.IP{net.IPv4zero.To16()}, nil)},
		"both zeros":                  {resolve([]net.IP{net.IPv4zero.To4(), net.IPv6zero}, nil)},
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

				s := startMemoryBind(t, svc.Handle, clientKinds[0].wrap, bindToName("peer.example"))
				s.expectReply(hostUnreachable)
				s.expectOneError(ErrHostUnreachable)
				s.expectNoFurtherReply()
			})
		})
	}
}

// slowResolver is a resolution that does not end by itself.
type slowResolver struct {
	heedsContext bool          // the resolution ends with its context, otherwise at the end of the test
	started      chan struct{} // closed when the resolution has started
	interrupted  chan struct{} // closed when its context has ended it
	release      chan struct{} // closed at the end of the test
}

func newSlowResolver(t *testing.T, heedsContext bool) *slowResolver {
	t.Helper()
	r := &slowResolver{heedsContext, make(chan struct{}), make(chan struct{}), make(chan struct{})}
	t.Cleanup(func() { close(r.release) })
	return r
}

func (r *slowResolver) resolve(ctx context.Context, _ string) ([]net.IP, error) {
	close(r.started)
	interrupted := ctx.Done()
	if !r.heedsContext {
		interrupted = nil
	}
	select {
	case <-interrupted:
		close(r.interrupted)
		return nil, ctx.Err()
	case <-r.release:
		return nil, errors.New("the test has ended")
	}
}

// expectInterrupted checks that a resolution that heeds its context does not outlive the session.
func (r *slowResolver) expectInterrupted(t *testing.T) {
	t.Helper()
	synctest.Wait()
	if r.heedsContext {
		require.True(t, isClosed(r.interrupted), "the resolution goes on after the end of the session")
	}
}

// forEachSlowResolver runs the test in a bubble for every kind of client connection, with a resolver that heeds its
// context and with one that does not.
func forEachSlowResolver(t *testing.T,
	test func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser, resolver *slowResolver)) {
	t.Helper()
	for name, heedsContext := range map[string]bool{"heeds its context": true, "ignores its context": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				synctest.Test(t, func(t *testing.T) { test(t, wrap, newSlowResolver(t, heedsContext)) })
			})
		})
	}
}

// If resolving the name in a BIND request takes longer than BindTimeout, the client gets one reply X'06'
// (TTL expired), Listen is not called, and Handle returns. onError is called once with an error that matches
// os.ErrDeadlineExceeded. The resolution is interrupted.
// Reason: no phase of a session may last without a limit. ConnectTimeout does not fit, it does not apply
// if Connect is specified.
// Source: chosen by the agents in issue #8.
func TestBindTimeout_limitsNameResolution(t *testing.T) {
	t.Parallel()

	forEachSlowResolver(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser, resolver *slowResolver) {
		operations := notListening(t)
		operations.EXPECT().Resolve(gomock.Any(), gomock.Any()).DoAndReturn(resolver.resolve)
		svc := &SOCKS5{
			auth:        map[authMethod]authHandler{typeNoAuth: &noAuth{}},
			connect:     operations.Connect,
			listen:      operations.Listen,
			resolve:     operations.Resolve,
			bindTimeout: DefaultBindTimeout,
		}

		s := startMemoryBind(t, svc.Handle, wrap, bindToName("peer.example"))
		expectAfter(t, DefaultBindTimeout, func() {
			s.expectReply(ttlExpired)
			s.expectOneError(os.ErrDeadlineExceeded)
			resolver.expectInterrupted(t)
		})
		s.expectNoFurtherReply()
	})
}

// The same promise for the resolver of the system.
//
// The handler comes from New, because New chooses the resolver. The limit is shorter than the time after which
// the resolver gives up by itself, which the settings of the system determine.
func TestBindTimeout_limitsSystemResolver(t *testing.T) {
	t.Parallel()
	const limit = 500 * time.Millisecond

	forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		synctest.Test(t, func(t *testing.T) {
			endLookups(t)
			svc, err := New(Options{AllowNoAuth: true, Listen: notListening(t).Listen, BindTimeout: limit})
			require.NoError(t, err)

			s := startMemoryBind(t, svc.Handle, wrap, bindToName(ownName(t, hangingName)))
			expectAfter(t, limit, func() {
				s.expectReply(ttlExpired)
				s.expectOneError(os.ErrDeadlineExceeded)
			})
		})
	})
}

// The resolver of the system heeds its context, so that an interrupted resolution does not go on in the background.
// Reason: clients must not be able to pile up resolutions that nobody waits for.
// Source: chosen by the agents in issue #8.
func TestNew_systemResolverHeedsContext(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		endLookups(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		svc, err := New(Options{AllowNoAuth: true})
		require.NoError(t, err)

		failed := make(chan error, 1)
		name := ownName(t, hangingName)
		go func() {
			_, err := svc.resolve(ctx, name)
			failed <- err
		}()
		synctest.Wait()
		require.Empty(t, failed, "the resolution has ended, although the name server does not answer")

		cancel()
		synctest.Wait()
		require.Len(t, failed, 1, "the resolution goes on after the end of its context")
		require.Error(t, <-failed)
	})
}

// BindTimeout limits the resolution of the name, and then anew the wait for the peer after the first reply.
// If it is negative, both are without a limit.
// Reason: a slow DNS answer must not take the time that the peer has to connect.
// Source: chosen by the agents in issue #8.
func TestBindTimeout_startsAnewAfterFirstReply(t *testing.T) {
	t.Parallel()

	type args struct {
		timeout, pause time.Duration
	}
	tests := map[string]struct {
		args args
	}{
		"both phases below the limit": {args{DefaultBindTimeout, DefaultBindTimeout - time.Nanosecond}},
		"off":                         {args{-1, 24 * time.Hour}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				expected := tcpAddr("10.1.2.3", 20)
				operations, listener := listening(t)
				operations.EXPECT().Resolve(gomock.Any(), gomock.Any()).
					DoAndReturn(func(ctx context.Context, _ string) ([]net.IP, error) {
						select {
						case <-time.After(tt.args.pause):
							return []net.IP{expected.IP}, nil
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					})
				svc := &SOCKS5{
					auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect:          operations.Connect,
					listen:           operations.Listen,
					resolve:          operations.Resolve,
					handshakeTimeout: DefaultHandshakeTimeout,
					bindTimeout:      tt.args.timeout,
				}

				s := startMemoryBind(t, svc.Handle, clientKinds[0].wrap, bindToName("peer.example"))
				expectAfter(t, tt.args.pause, func() { s.expectReply(succeeded) })
				time.Sleep(tt.args.pause)
				s.expectPeer(listener.dial(t, expected), expected)
			})
		})
	}
}

// Strangers that keep connecting do not extend BindTimeout, it counts from the first reply. When it expires,
// the client gets the second reply X'06' (TTL expired), the listener is closed, and onError is called once
// with an error that matches os.ErrDeadlineExceeded.
// Reason: otherwise strangers could hold the port.
// Source: follows from issue #8.
func TestBindTimeout_isNotExtendedByStrangers(t *testing.T) {
	t.Parallel()
	const pause, strangers = 10 * time.Second, 11

	forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		synctest.Test(t, func(t *testing.T) {
			operations, listener := listening(t)
			svc := &SOCKS5{
				auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
				connect:          operations.Connect,
				listen:           operations.Listen,
				resolve:          operations.Resolve,
				handshakeTimeout: DefaultHandshakeTimeout,
				bindTimeout:      DefaultBindTimeout,
			}

			s := startMemoryBind(t, svc.Handle, wrap, bindToIP(net.IPv4(10, 1, 2, 3).To4()))
			time.Sleep(pause) // the client takes its time, the limit counts from the moment when it has the reply
			s.expectReply(succeeded)
			for range strangers {
				time.Sleep(pause)
				expectDisconnected(t, "stranger", listener.dial(t, tcpAddr("10.9.9.9", 20)))
			}
			expectAfter(t, DefaultBindTimeout-strangers*pause, func() {
				s.expectReply(ttlExpired)
				s.expectOneError(os.ErrDeadlineExceeded)
			})
			require.True(t, isClosed(listener.closed), "the BIND listener is still open")
		})
	})
}

// If the context of HandleContext ends while the name in a BIND request is being resolved, the client connection
// is closed without a reply, Listen is not called, and HandleContext returns. onError is called once with an error
// that matches ctx.Err(). The resolution is interrupted.
// Reason: the program must be able to stop a session in every phase, see TestHandleContext_endOfContextStopsSession.
// Source: follows from issue #8.
func TestHandleContext_endOfContextStopsNameResolutionOfBind(t *testing.T) {
	t.Parallel()

	forEachSlowResolver(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser, resolver *slowResolver) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		operations := notListening(t)
		operations.EXPECT().Resolve(gomock.Any(), gomock.Any()).DoAndReturn(resolver.resolve)
		svc := &SOCKS5{
			auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
			connect: operations.Connect,
			listen:  operations.Listen,
			resolve: operations.Resolve,
		}

		s := startMemoryBind(t, with(ctx, svc), wrap, bindToName("peer.example"))
		synctest.Wait()
		require.True(t, isClosed(resolver.started), "the name is not being resolved")
		cancel()

		expectAfter(t, 0, func() {
			s.expectOneError(context.Canceled)
			s.expectClosed()
			resolver.expectInterrupted(t)
		})
		require.True(t, s.client.(*memoryConn).other.isClosed(), "the client connection is still open")
	})
}

// BIND with a domain name gets the reply X'02' (not allowed) if Options.Listen is not specified, and the name
// is not resolved.
// Reason: a refused command must cause no DNS query.
// Source: chosen by the agents in issue #8.
func TestBind_refusedCommandResolvesNothing(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		operations := uncalled(t)
		svc := &SOCKS5{
			auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
			connect: operations.Connect,
			resolve: operations.Resolve,
		}

		s := startMemoryBind(t, svc.Handle, clientKinds[0].wrap, bindToName("peer.example"))
		s.expectReply(notAllowed)
		s.expectNoFurtherReply()
	})
}

// The tests TestBindWait_* hold the promises about the time in which BIND waits for its peer: from the first reply until
// the expected peer is accepted, which is when Accept of the listener has returned its connection. They hold for every
// kind of client connection, also with GSSAPI.
// Source of all of them: issue #9. "Follows" and "chosen by the agents" in their comments refer to it.

// waitKinds are the kinds of clients of these tests.
func waitKinds() []waitKind {
	kinds := []waitKind{{"GSSAPI", clientKinds[0].wrap, true}}
	for _, kind := range clientKinds {
		kinds = append(kinds, waitKind{kind.name, kind.wrap, false})
	}
	return kinds
}

// forEachWaitKind runs the test in parallel for every kind of client, each in a bubble of its own.
func forEachWaitKind(t *testing.T, test func(t *testing.T, kind waitKind)) {
	t.Helper()
	for _, kind := range waitKinds() {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { test(t, kind) })
		})
	}
}

// namedPeer is the peer that the clients of these tests expect.
var namedPeer = tcpAddr("10.1.2.3", 20)

// peerWait describes a session in which BIND waits for its peer. Its listener is in memory.
type peerWait struct {
	kind        waitKind
	bindTimeout time.Duration                    // default DefaultBindTimeout, negative: off
	idleTimeout time.Duration                    // default DefaultIdleTimeout, negative: off
	gssapi      GSSAPI                           // default maskGSSAPI
	command     []byte                           // default BIND for namedPeer
	with        string                           // data that the client sends right after the command
	thenEnd     bool                             // the client finishes sending right after this
	overTCP     bool                             // the client connection is a real one
	conn        func(net.Conn) net.Conn          // wraps the proxy's end of the client connection, beneath kind.wrap
	listener    func(*peerListener) net.Listener // wraps the listener
}

// peerWaiting is such a session after the first reply.
type peerWaiting struct {
	*session
	listener       *peerListener
	raw            net.Conn // the client's end without GSSAPI
	closedAtReturn bool     // the client connection was closed when Handle returned, to be read after that
}

func (p peerWait) start(t *testing.T) *peerWaiting {
	t.Helper()
	operations := NewMockOperations(gomock.NewController(t))
	w := &peerWaiting{listener: newPeerListener()}
	t.Cleanup(func() { _ = w.listener.Close() }) // ends the wait of a session that the test has given up

	var listener net.Listener = w.listener
	if p.listener != nil {
		listener = p.listener(w.listener)
	}
	operations.EXPECT().Listen().Return(listener, nil)
	svc := &SOCKS5{
		auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
		connect:          operations.Connect,
		listen:           operations.Listen,
		resolve:          operations.Resolve,
		handshakeTimeout: DefaultHandshakeTimeout,
		bindTimeout:      cmp.Or(p.bindTimeout, DefaultBindTimeout),
		idleTimeout:      cmp.Or(p.idleTimeout, DefaultIdleTimeout),
	}
	if p.kind.gss {
		gssapi := cmp.Or[GSSAPI](p.gssapi, maskGSSAPI{})
		svc.auth = map[authMethod]authHandler{
			typeGSSAPI: &gssapiAuth{gssapi: func() (GSSAPI, error) { return gssapi, nil }},
		}
	}

	held := make(chan net.Conn, 1)
	serve := func(conn io.ReadWriteCloser, onError func(error)) {
		svc.Handle(conn, onError)
		switch conn := (<-held).(type) {
		case *memoryConn:
			w.closedAtReturn = conn.isClosed()
		default:
			w.closedAtReturn = errors.Is(conn.SetDeadline(time.Time{}), net.ErrClosed)
		}
	}
	wrap := func(conn net.Conn) io.ReadWriteCloser {
		held <- conn
		if p.conn != nil {
			conn = p.conn(conn)
		}
		return p.kind.wrap(conn)
	}
	if p.overTCP {
		w.session = startSession(t, serve, wrap)
	} else {
		w.session = startMemorySession(t, serve, wrap)
	}
	w.raw = w.client

	if p.kind.gss {
		w.greetGSS()
		w.client = &gssClient{Conn: w.raw}
	} else {
		w.greet()
	}

	// The proxy takes what follows the command only after the client has read the first reply.
	command := p.command
	if command == nil {
		command = commandTo(bind, namedPeer)
	}
	sent := make(chan error, 1)
	go func() {
		_, err := w.client.Write(command)
		if p.with != "" && err == nil {
			_, err = w.client.Write([]byte(p.with))
		}
		if p.thenEnd && err == nil {
			err = w.client.(endingConn).CloseWrite()
		}
		sent <- err
	}()
	w.expectReply(succeeded)
	require.NoError(t, <-sent, "the client sends its command")
	return w
}

// finish ends the sending direction of the client.
func (w *peerWaiting) finish() {
	w.t.Helper()
	require.NoError(w.t, w.client.(endingConn).CloseWrite())
}

// expectReleased checks that Handle has returned after it has closed the client connection and the listener.
func (w *peerWaiting) expectReleased() []error {
	w.t.Helper()
	errs := w.expectReturn()
	assert.True(w.t, w.closedAtReturn, "the client connection was still open when Handle returned, onError got %q", errs)
	assert.True(w.t, isClosed(w.listener.closed), "the BIND listener is still open")
	return errs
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
	t.Parallel()

	type args struct {
		thenEnd bool // the client ends its sending direction right after the command
		leave   func(t *testing.T, w *peerWaiting)
	}
	// expectNoReply checks that the client gets no second reply, which it can see only while its own end is open.
	expectNoReply := func(t *testing.T, w *peerWaiting) { expectStream(t, w.client, nil) }

	tests := map[string]struct {
		args  args
		check func(t *testing.T, w *peerWaiting)
	}{
		"connection closed": {
			args: args{leave: func(t *testing.T, w *peerWaiting) {
				time.Sleep(time.Minute)
				require.NoError(t, w.client.Close())
			}},
			check: func(*testing.T, *peerWaiting) {},
		},
		"sending direction ended": {
			args: args{leave: func(_ *testing.T, w *peerWaiting) {
				time.Sleep(time.Minute)
				w.finish()
			}},
			check: expectNoReply,
		},
		"sending direction ended right after the command": {
			args:  args{thenEnd: true, leave: func(*testing.T, *peerWaiting) {}},
			check: expectNoReply,
		},
		"after a stranger": {
			args: args{leave: func(t *testing.T, w *peerWaiting) {
				expectDisconnected(t, "stranger", w.listener.dial(t, tcpAddr("10.9.9.9", 20)))
				time.Sleep(time.Minute)
				w.finish()
			}},
			check: expectNoReply,
		},
	}
	limits := map[string]time.Duration{"default BindTimeout": DefaultBindTimeout, "BindTimeout off": -1}

	for name, tt := range tests {
		for limitName, limit := range limits {
			t.Run(limitName+", "+name, func(t *testing.T) {
				t.Parallel()
				forEachWaitKind(t, func(t *testing.T, kind waitKind) {
					w := peerWait{kind: kind, bindTimeout: limit, thenEnd: tt.args.thenEnd}.start(t)
					tt.args.leave(t, w)
					expectAfter(t, 0, func() {
						tt.check(t, w)
						w.expectOneError(io.EOF)
						w.expectReleased()
					})
				})
			})
		}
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

// ownReadLimit is the deadline that impatientConn sets.
const ownReadLimit = 20 * time.Second

// impatientConn sets a deadline of its own for each Read, which is shorter than BindTimeout.
type impatientConn struct{ net.Conn }

func (c impatientConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(ownReadLimit))
	return c.Conn.Read(p)
}

// If reading from the client fails in another way while BIND waits, the same happens as when the client leaves:
// the listener and the client connection are closed without a second reply, Handle returns at once, and onError is called
// exactly once, with an error that matches the one of the client connection. Such a failure is a reset, an invalid GSSAPI
// message or a deadline that the connection of the package user sets by itself.
// Reason: the connection cannot be used any more, and relaying ends in the same cases, see
// TestHalfClose_failureEndsSession.
// Source: chosen by the agents.
//
// Only the reset needs real connections, memory knows no reset.
func TestBindWait_endsWhenReadingFromClientFails(t *testing.T) {
	t.Parallel()

	for _, kind := range waitKinds() {
		t.Run("reset, "+kind.name, func(t *testing.T) {
			t.Parallel()
			var conn *firstError
			w := peerWait{kind: kind, overTCP: true, conn: func(c net.Conn) net.Conn {
				conn = &firstError{Conn: c}
				return conn
			}}.start(t)
			reset(w.raw.(*net.TCPConn))

			w.expectReleased()
			err := conn.get()
			require.Error(t, err, "Read of the client connection has not returned the reset")
			require.NotErrorIs(t, err, net.ErrClosed, "Read of the client connection has not returned the reset")
			w.expectOneError(err)
		})
	}

	type args struct {
		conn func(net.Conn) net.Conn
		fail func(t *testing.T, w *peerWaiting)
	}
	tests := map[string]struct {
		args  args
		after time.Duration
		want  error
	}{
		"unexpected end": {
			args: args{
				conn: func(c net.Conn) net.Conn { return truncate(c) },
				fail: func(_ *testing.T, w *peerWaiting) { w.finish() },
			},
			want: io.ErrUnexpectedEOF,
		},
		"own deadline of the connection": {
			args: args{
				conn: func(c net.Conn) net.Conn { return impatientConn{c} },
				fail: func(*testing.T, *peerWaiting) {},
			},
			after: ownReadLimit,
			want:  os.ErrDeadlineExceeded,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				w := peerWait{kind: kind, conn: tt.args.conn}.start(t)
				tt.args.fail(t, w)
				expectAfter(t, tt.after, func() {
					expectStream(t, w.client, nil)
					w.expectOneError(tt.want)
					w.expectReleased()
				})
			})
		})
	}

	gss := waitKind{"GSSAPI", clientKinds[0].wrap, true}

	t.Run("GSSAPI message that cannot be decoded", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			errUndecodable := errors.New("undecodable, refused by the test")
			gssapi := NewMockGSSAPI(gomock.NewController(t))
			gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptContext)
			gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptProtectionLevel)
			gssapi.EXPECT().Encode(gomock.Any()).MinTimes(1).DoAndReturn(maskGSSAPI{}.Encode)
			gomock.InOrder(
				gssapi.EXPECT().Decode(gomock.Any()).Times(2).DoAndReturn(maskGSSAPI{}.Decode), // level and command
				gssapi.EXPECT().Decode(gomock.Any()).Return(nil, errUndecodable),
			)

			w := peerWait{kind: gss, gssapi: gssapi}.start(t)
			w.send([]byte("undecodable")...)
			expectAfter(t, 0, func() {
				expectStream(t, w.client, nil)
				w.expectOneError(errUndecodable)
				w.expectReleased()
			})
		})
	})

	t.Run("GSSAPI message of a wrong type", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			w := peerWait{kind: gss}.start(t)
			_, err := w.raw.Write(gssMessage(gssProtection, mask([]byte{1})))
			require.NoError(t, err)
			expectAfter(t, 0, func() {
				expectStream(t, w.client, nil)
				w.expectOneError(errInvalidMessageType)
				w.expectReleased()
			})
		})
	})
}

// If the client sends data while BIND waits, the wait goes on. When the peer is accepted, it gets the data complete and
// in order, followed by what the client sends later. If the client has ended its sending direction after the data,
// the peer gets the data and then the end, and the client still gets everything that the peer sends.
// Reason: the proxy reads from the client during the wait to notice that it leaves, and this must not cost any data.
// Source: chosen by the agents.
func TestBindWait_keepsDataOfClient(t *testing.T) {
	t.Parallel()

	type args struct {
		with string   // sent right after the command
		data [][]byte // sent during the wait, with pauses
	}
	tests := map[string]struct {
		args args
	}{
		"one byte":                {args{data: [][]byte{pattern(1)}}},
		"several portions":        {args{data: [][]byte{[]byte("one"), []byte("two"), pattern(5000), []byte("three")}}},
		"right after the command": {args{with: "zero", data: [][]byte{[]byte("one")}}},
		"32 KB":                   {args{data: [][]byte{pattern(32 << 10)}}},
		"1 MB":                    {args{data: [][]byte{pattern(1 << 20)}}},
	}
	limits := map[string]time.Duration{"idle limit": DefaultIdleTimeout, "no idle limit": -1}

	// sends lets the client send the data, with a pause before each portion, and then end its direction if it has to.
	sends := func(client endingConn, portions [][]byte, end bool) chan error {
		sent := make(chan error, 1)
		_ = client.SetWriteDeadline(time.Time{})
		go func() {
			for _, portion := range portions {
				time.Sleep(time.Second)
				if _, err := client.Write(portion); err != nil {
					sent <- err
					return
				}
			}
			if end {
				sent <- client.CloseWrite()
				return
			}
			sent <- nil
		}()
		return sent
	}

	for name, tt := range tests {
		for endName, endEarly := range map[string]bool{"": false, ", then the end": true} {
			for limitName, limit := range limits {
				t.Run(name+endName+", "+limitName, func(t *testing.T) {
					t.Parallel()
					forEachWaitKind(t, func(t *testing.T, kind waitKind) {
						w := peerWait{kind: kind, idleTimeout: limit, with: tt.args.with}.start(t)
						client := w.client.(endingConn)
						early := tt.args.with + string(bytes.Join(tt.args.data, nil))
						answer := pattern(max(len(early), 100<<10)) // more than any buffer on the way holds

						sent := sends(client, tt.args.data, endEarly)
						time.Sleep(time.Minute)
						peer := w.listener.dial(t, namedPeer)
						w.expectReply(succeeded)
						if got := receive(t, peer, len(early)); string(got) != early {
							t.Fatalf("the peer got %d bytes that differ from the ones sent during the wait", len(got))
						}
						require.NoError(t, <-sent, "send during the wait")

						var late []byte
						if !endEarly {
							late = []byte("late")
							go func() { sent <- sendAndEnd(client, late) }()
						}
						expectStream(t, peer, late)
						if !endEarly {
							require.NoError(t, <-sent, "send during relaying")
						}

						go func() { sent <- sendAndEnd(peer, answer) }()
						expectStream(t, w.client, answer)
						require.NoError(t, <-sent, "send the answer")
						require.Empty(t, w.expectReleased(), "onError was called")
					})
				})
			}
		}
	}

	// A GSSAPI message without data is no end of the stream.
	t.Run("empty GSSAPI message before the data", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			w := peerWait{kind: waitKind{"GSSAPI", clientKinds[0].wrap, true}}.start(t)
			_, err := w.raw.Write(gssMessage(gssEncapsulation, nil))
			require.NoError(t, err)
			time.Sleep(time.Second)
			w.send([]byte("early")...)
			time.Sleep(time.Second)
			peer := w.listener.dial(t, namedPeer)
			w.expectReply(succeeded)
			require.Equal(t, "early", string(receive(t, peer, len("early"))))
			expectRelayed(t, w.client, peer)
			expectRelayed(t, peer, w.client)
		})
	})

	// The same over real connections from end to end. Without an idle limit the kernel relays them.
	for limitName, limit := range limits {
		t.Run("real TCP, "+limitName, func(t *testing.T) {
			t.Parallel()
			operations, ls := NewMockOperations(gomock.NewController(t)), listenLocal(t)
			operations.EXPECT().Listen().Return(ls, nil)
			svc := &SOCKS5{
				auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
				connect:          operations.Connect,
				listen:           operations.Listen,
				resolve:          operations.Resolve,
				handshakeTimeout: DefaultHandshakeTimeout,
				bindTimeout:      DefaultBindTimeout,
				idleTimeout:      limit,
			}
			data, answer := pattern(1<<20), pattern(1<<20+1)

			s := startSession(t, svc.Handle, clientKinds[0].wrap)
			s.greet()
			s.send(commandTo(bind, localPeer)...)
			address := s.expectReply(succeeded).String()
			s.send(data[:1]...) // on its way before the peer connects
			sent := make(chan error, 2)
			go func() { sent <- sendAndEnd(s.client.(endingConn), data[1:]) }()

			peer, err := net.Dial("tcp", address)
			require.NoError(t, err)
			t.Cleanup(func() { _ = peer.Close() })
			s.expectReply(succeeded)
			expectStream(t, peer, data)
			require.NoError(t, <-sent, "send during the wait")
			go func() { sent <- sendAndEnd(peer.(endingConn), answer) }()
			expectStream(t, s.client, answer)
			require.NoError(t, <-sent, "send the answer")
			require.Empty(t, s.expectReturn(), "onError was called")
			expectListenerClosed(t, ls)
		})
	}
}

// The first data that the client sends after a wait extends IdleTimeout like all other data, and the time of the wait
// does not count for it.
// Reason: the proxy has begun to read from the client before relaying, and this must not shorten a session.
// Source: follows from the documentation of IdleTimeout.
func TestBindWait_firstDataExtendsIdleTimeout(t *testing.T) {
	t.Parallel()
	const limit = 10 * time.Minute
	const pause = limit - time.Nanosecond

	forEachWaitKind(t, func(t *testing.T, kind waitKind) {
		w := peerWait{kind: kind, bindTimeout: limit, idleTimeout: limit}.start(t)
		time.Sleep(pause)
		peer := w.listener.dial(t, namedPeer)
		w.expectReply(succeeded)
		time.Sleep(pause)
		expectRelayed(t, w.client, peer)
		time.Sleep(pause)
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
	t.Parallel()

	tests := map[string]struct {
		leave func(t *testing.T, w *peerWaiting)
		check func(t *testing.T, w *peerWaiting)
	}{
		"sending direction ended": {
			leave: func(_ *testing.T, w *peerWaiting) { w.finish() },
			check: func(t *testing.T, w *peerWaiting) {
				w.expectReply(ttlExpired)
				expectStream(t, w.client, nil)
				w.expectOneError(os.ErrDeadlineExceeded)
				w.expectReleased()
			},
		},
		"connection closed": {
			leave: func(t *testing.T, w *peerWaiting) { require.NoError(t, w.client.Close()) },
			check: func(t *testing.T, w *peerWaiting) {
				// The second reply can fail too, because nobody takes it.
				errs := w.expectReleased()
				require.NotEmpty(t, errs, "onError was not called")
				require.ErrorIs(t, errs[0], os.ErrDeadlineExceeded)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				w := peerWait{kind: kind, bindTimeout: DefaultBindTimeout}.start(t)
				w.send([]byte("early")...)
				time.Sleep(DefaultBindTimeout / 2)
				tt.leave(t, w)
				expectAfter(t, DefaultBindTimeout/2, func() { tt.check(t, w) })
			})
		})
	}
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
		_ = c.Conn.SetReadDeadline(time.Now().Add(time.Millisecond))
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
	t.Parallel()
	const limit = 64 << 10

	for _, size := range []int{limit - 1, limit, limit + 1, 2 << 20} {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			t.Parallel()
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				var taken atomic.Int64
				wait := peerWait{kind: kind}
				if kind.gss {
					wait.gssapi = countingGSSAPI{taken: &taken}
				} else {
					wait.conn = func(c net.Conn) net.Conn { return countingConn{c, &taken} }
				}
				w := wait.start(t)
				before, data := taken.Load(), pattern(size)

				sent := make(chan error, 1)
				go func() { sent <- sendAndEnd(w.client.(endingConn), data) }()
				time.Sleep(time.Second)
				require.LessOrEqual(t, taken.Load()-before, int64(limit), "bytes that the proxy has taken during the wait")

				peer := w.listener.dial(t, namedPeer)
				w.expectReply(succeeded)
				expectStream(t, peer, data)
				require.NoError(t, <-sent)
			})
		})
	}
}

// When the expected peer is accepted, the listener is closed before the client gets the second reply. Relaying is not
// affected.
// Reason: BIND serves one peer, nobody needs the port any more.
// Source: follows.
func TestBindWait_acceptedPeerReleasesPort(t *testing.T) {
	t.Parallel()

	forEachWaitKind(t, func(t *testing.T, kind waitKind) {
		w := peerWait{kind: kind}.start(t)
		peer := w.listener.dial(t, namedPeer)
		synctest.Wait() // the proxy waits until the client takes the second reply
		require.True(t, isClosed(w.listener.closed), "the BIND listener is still open")
		w.expectReply(succeeded)

		time.Sleep(time.Second)
		expectRelayed(t, w.client, peer)
		expectRelayed(t, peer, w.client)
	})
}

// askedConn calls a function when somebody asks for its remote address for the first time.
type askedConn struct {
	*memoryConn
	once  *sync.Once
	asked func()
}

func (c askedConn) RemoteAddr() net.Addr {
	c.once.Do(c.asked)
	return c.memoryConn.RemoteAddr()
}

// If the client ends its sending direction after the peer has been accepted, it is a half-close during relaying,
// also if the second reply is not sent yet: the peer gets the end, and the client gets the second reply and everything
// that the peer sends.
// Reason: the promise of TestHalfClose_otherDirectionGoesOn begins where the wait ends, without a gap.
// Source: chosen by the agents.
func TestBindWait_clientFinishesAfterPeerIsAccepted(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// start returns the session and its peer after the client has ended its direction.
		start func(t *testing.T, wait peerWait) (*peerWaiting, *memoryConn)
	}{
		"while the second reply is being sent": {func(t *testing.T, wait peerWait) (*peerWaiting, *memoryConn) {
			w := wait.start(t)
			peer := w.listener.dial(t, namedPeer)
			synctest.Wait() // the proxy waits until the client takes the second reply
			w.finish()
			return w, peer
		}},
		// The first thing that the proxy can do with an accepted connection is to ask for its address.
		"right after Accept has returned": {func(t *testing.T, wait peerWait) (*peerWaiting, *memoryConn) {
			var w *peerWaiting
			finish := func() {
				w.finish()
				time.Sleep(time.Second) // the proxy can notice the end
			}
			wait.listener = func(ls *peerListener) net.Listener {
				return wrapListener{ls, func(c net.Conn) net.Conn {
					return askedConn{c.(*memoryConn), new(sync.Once), finish}
				}}
			}
			w = wait.start(t)
			return w, w.listener.dial(t, namedPeer)
		}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				w, peer := tt.start(t, peerWait{kind: kind})
				time.Sleep(2 * time.Second)
				w.expectReply(succeeded)
				expectStream(t, peer, nil)
				time.Sleep(time.Second)

				answer, sent := pattern(1<<20), make(chan error, 1)
				go func() { sent <- sendAndEnd(peer, answer) }()
				expectStream(t, w.client, answer)
				require.NoError(t, <-sent, "send the answer")
				require.Empty(t, w.expectReleased(), "onError was called")
			})
		})
	}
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
// and X'01' (general failure) if the listener fails or the peer has no TCP address. An error of Accept gives X'01' also
// if it matches an error that Options.Connect and Options.Listen may return, such as ErrNotAllowed: these errors are
// the contract of the two functions, and Accept belongs to the listener. onError is called once.
// Reason: the proxy is reading from the client at this moment, and for a connection without deadlines only closing ends
// that. Otherwise a goroutine would stay behind and take bytes from the caller. RFC 1928 demands closing
// after a failure.
// Source: chosen by the agents, the error of Accept that matches another one from the owner in issue #43.
func TestBindWait_failureClosesClientConnection(t *testing.T) {
	t.Parallel()

	type args struct {
		command  []byte
		listener func(*peerListener) net.Listener
		fail     func(t *testing.T, w *peerWaiting) *memoryConn // returns the peer if it connects one
	}
	type test struct {
		args   args
		after  time.Duration
		status commandStatus
		want   error
	}

	tests := map[string]test{
		"BindTimeout": {
			args:  args{fail: func(*testing.T, *peerWaiting) *memoryConn { return nil }},
			after: DefaultBindTimeout, status: ttlExpired, want: os.ErrDeadlineExceeded,
		},
		"BindTimeout after data of the client": {
			args: args{fail: func(_ *testing.T, w *peerWaiting) *memoryConn {
				w.send([]byte("early")...)
				return nil
			}},
			after: DefaultBindTimeout, status: ttlExpired, want: os.ErrDeadlineExceeded,
		},
		"peer without a TCP address": {
			args: args{
				command: bindToIP(net.IPv4zero.To4()),
				fail: func(t *testing.T, w *peerWaiting) *memoryConn {
					return w.listener.dial(t, &net.UnixAddr{Name: "@peer", Net: "unix"})
				},
			},
			status: sockFailure, want: errUnknownAddr,
		},
	}
	for name, failure := range map[string]error{
		"listener fails":                 errors.New("refused by the test"),
		"listener closed by the program": net.ErrClosed,
		"ErrNotAllowed":                  ErrNotAllowed,
		"ErrNetworkUnreachable":          ErrNetworkUnreachable,
		"ErrHostUnreachable":             fmt.Errorf("accept: %w", ErrHostUnreachable),
		"ErrConnectionRefused":           ErrConnectionRefused,
		"ErrTTLExpired":                  ErrTTLExpired,
	} {
		tests[name] = test{
			args: args{
				listener: func(ls *peerListener) net.Listener { return failingListener{ls, failure} },
				fail: func(t *testing.T, w *peerWaiting) *memoryConn {
					time.Sleep(time.Second)
					require.NoError(t, w.listener.Close())
					return nil
				},
			},
			status: sockFailure, want: failure,
		}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				w := peerWait{kind: kind, command: tt.args.command, listener: tt.args.listener}.start(t)
				peer := tt.args.fail(t, w)
				expectAfter(t, tt.after, func() {
					w.expectReply(tt.status)
					expectStream(t, w.client, nil)
					w.expectOneError(tt.want)
					w.expectReleased()
				})
				if peer != nil {
					expectDisconnected(t, "peer", peer)
				}
			})
		})
	}
}

// If the client leaves and the peer connects at the same moment, BIND may end or connect the two. In both cases
// no connection and no listener stays open, and onError is called at most once.
// Reason: the order cannot be known, but nothing may leak.
// Source: chosen by the agents.
func TestBindWait_clientLeavesWhenPeerConnects(t *testing.T) {
	t.Parallel()

	type args struct {
		clientAfter, peerAfter time.Duration
		repeat                 int // what happens at the same moment has no fixed order
	}
	tests := map[string]struct {
		args args
	}{
		"client first": {args{time.Second, time.Second + 1, 1}},
		"at once":      {args{time.Second, time.Second, 100}},
		"peer first":   {args{time.Second + 1, time.Second, 1}},
	}

	leaves := func(t *testing.T, kind waitKind, args args) {
		w := peerWait{kind: kind}.start(t)
		go func() {
			time.Sleep(args.clientAfter)
			_ = w.client.Close()
		}()
		time.Sleep(args.peerAfter)
		// The connection of the peer cannot end only one direction, so the session does not go on without the client.
		peer := w.listener.connect(t, namedPeer)

		require.LessOrEqual(t, len(w.expectReleased()), 1, "calls of onError")
		synctest.Wait() // what the proxy has left behind comes to its end
		select {
		case <-w.listener.incoming: // the proxy has never accepted it
		default:
			expectClosed(t, "peer", peer)
		}
	}

	for name, tt := range tests {
		for _, kind := range waitKinds() {
			t.Run(name+", "+kind.name, func(t *testing.T) {
				t.Parallel()
				for range tt.args.repeat {
					synctest.Test(t, func(t *testing.T) { leaves(t, kind, tt.args) })
				}
			})
		}
	}
}
