package proxyme

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
)

// The tests of the address in the success replies to CONNECT and BIND. A reply can name an address only if it is
// a *net.TCPAddr with an IPv4 or IPv6 address, which has 4 or 16 bytes. Every other address is "unknown".
// A command fails for lack of an address only if its client cannot do without it.
// Source of all of them: issue #16. "Owner", "follows" and "chosen by the agents" in the comments refer to it.

// connectRequests are requests of CONNECT with each type of address.
var connectRequests = map[string][]byte{
	"IPv4": commandTo(connect, tcpAddr("10.1.2.3", 80)),
	"IPv6": append(append([]byte{protoVersion, uint8(connect), 0, uint8(ipv6)},
		net.ParseIP("2001:db8::1")...), 0, 80),
	"domain name": connectToDomain("example.com"),
}

// expectConnected starts a CONNECT whose connection to the remote server has the given local address, and checks that
// the client gets the reply, byte for byte, and nothing else of the proxy, that data is relayed in both directions up
// to its end, and that Handle then returns without a call of onError.
func expectConnected(t *testing.T, local net.Addr, request, reply []byte) {
	t.Helper()
	ls := listenLocal(t)
	dialed, err := net.Dial("tcp", ls.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = dialed.Close() })
	remote := accept(t, ls).(*net.TCPConn)

	socks5 := newSOCKS5(t, Options{Connect: func(int, []byte, int) (net.Conn, error) {
		return ending{reportedConn{dialed, local}, dialed.(*net.TCPConn).CloseWrite}, nil
	}})
	s := startSession(t, socks5.Handle, clientKinds[0].wrap)
	s.greet()
	s.send(request...)
	if got := s.receive(len(reply)); !bytes.Equal(got, reply) {
		t.Fatalf("the client got the reply % x, want % x", got, reply)
	}

	if err := sendAndEnd(s.client.(*net.TCPConn), []byte("ping")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	expectStream(t, remote, []byte("ping"))
	if err := sendAndEnd(remote, []byte("pong")); err != nil {
		t.Fatalf("remote write: %v", err)
	}
	expectStream(t, s.client, []byte("pong")) // a second reply would stand before it

	if errs := s.expectReturn(); len(errs) != 0 {
		t.Errorf("onError got %q, want no call", errs)
	}
}

// CONNECT over a connection whose local address is unknown succeeds. The client gets exactly one reply, succeeded
// with the IPv4 address 0.0.0.0:0.
// Reason: Options.Connect may return a custom tunnel, which often has no TCP address. The client already has its
// connection, the address only informs it. Zeros are the usual way to say that there is none.
// Source: owner. That a *net.TCPAddr that is nil or has no valid IP is also unknown was chosen by the agents.
//
// The reply is the same whatever type of address the client has requested.
// Reason: the type of the request says nothing about the local address.
// Source: chosen by the agents.
//
// After this reply the session goes on like any other CONNECT: data is relayed in both directions, and onError is not
// called because of the address.
// Reason: the reply alone is of no use, and an unknown address is not an error of the session.
// Source: owner that the session does not fail, relaying follows, onError was chosen by the agents.
func TestConnect_unknownLocalAddress(t *testing.T) {
	for _, local := range unknownAddrs {
		for name, request := range connectRequests {
			t.Run(local.name+", request with "+name, func(t *testing.T) {
				expectConnected(t, local.addr, request, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			})
		}
	}
}

// CONNECT over a connection whose local address is known: the reply names its IP and port, an IPv4-mapped IPv6 address
// as IPv4. 0.0.0.0 and :: with a port are known addresses too. The type of the address in the request does not matter.
// Reason: clients may use this address.
// Source: follows.
func TestConnect_knownLocalAddress(t *testing.T) {
	v6 := net.ParseIP("2001:db8::7")

	tests := []struct {
		name  string
		local *net.TCPAddr
		reply []byte
	}{
		{"IPv4", &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7).To4(), Port: 0x1234},
			[]byte{5, 0, 0, 1, 192, 0, 2, 7, 0x12, 0x34}},
		{"IPv4-mapped IPv6", &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7).To16(), Port: 0x1234},
			[]byte{5, 0, 0, 1, 192, 0, 2, 7, 0x12, 0x34}},
		{"IPv6", &net.TCPAddr{IP: v6, Port: 0x1234},
			append(append([]byte{5, 0, 0, 4}, v6...), 0x12, 0x34)},
		{"0.0.0.0 with a port", &net.TCPAddr{IP: net.IPv4zero.To4(), Port: 0x1234},
			[]byte{5, 0, 0, 1, 0, 0, 0, 0, 0x12, 0x34}},
		{":: with a port", &net.TCPAddr{IP: net.IPv6zero, Port: 0x1234},
			append(append([]byte{5, 0, 0, 4}, net.IPv6zero...), 0x12, 0x34)},
	}
	for _, tt := range tests {
		for name, request := range connectRequests {
			t.Run(tt.name+", request with "+name, func(t *testing.T) {
				expectConnected(t, tt.local, request, tt.reply)
			})
		}
	}
}

// reportedListener is a peerListener that reports the given address.
type reportedListener struct {
	*peerListener
	addr net.Addr
}

func (l reportedListener) Addr() net.Addr { return l.addr }

func (l *peerListener) expectClosed(t *testing.T) {
	t.Helper()
	select {
	case <-l.closed:
	default:
		t.Error("the BIND listener is still open")
	}
}

// BIND whose listener has an unknown address fails: the only reply is X'01' (general failure), no peer is awaited,
// the listener is closed when Handle returns, and onError is called once.
// Reason: the first reply tells where the peer has to connect. Without this address nobody can tell it to the peer.
// Source: chosen by the agents.
func TestBind_unknownListenerAddress(t *testing.T) {
	for _, local := range unknownAddrs {
		t.Run(local.name, func(t *testing.T) {
			t.Parallel()
			ls := newPeerListener()
			ls.connect(t, tcpAddr("10.1.2.3", 20)) // would be accepted at once
			listen := func() (net.Listener, error) { return reportedListener{ls, local.addr}, nil }

			s := startBind(t, newSOCKS5(t, Options{Listen: listen}), bindToIP(net.IPv4zero.To4()))
			s.expectReply(sockFailure)
			s.expectNoFurtherReply()
			if errs := s.expectReturn(); len(errs) != 1 {
				t.Errorf("onError got %q, want one error", errs)
			}
			ls.expectClosed(t)
			if len(ls.incoming) != 1 {
				t.Error("BIND has accepted a peer")
			}
		})
	}
}

// BIND to 0.0.0.0 or ::, which accepts any peer, fails if the address of the accepted peer is unknown: the second reply
// is X'01' (general failure), the connections of the peer and of the client are closed, and onError is called once.
// Reason: the client has turned the check of the peer off, so this reply is its only way to learn who has connected.
// Source: chosen by the agents.
func TestBind_unknownPeerAddress(t *testing.T) {
	for name, anyIP := range map[string]net.IP{"0.0.0.0": net.IPv4zero.To4(), "::": net.IPv6zero} {
		for _, from := range unknownAddrs {
			t.Run(name+", "+from.name, func(t *testing.T) {
				ls := newPeerListener()
				s := startBind(t, newSOCKS5(t, Options{Listen: ls.listen}), bindToIP(anyIP))
				s.expectReply(succeeded)
				peer := ls.connect(t, from.addr)
				s.expectReply(sockFailure)
				expectStream(t, s.client, nil)
				expectClosed(t, "peer", peer)
				if errs := s.expectReturn(); len(errs) != 1 {
					t.Errorf("onError got %q, want one error", errs)
				}
			})
		}
	}
}

// The tests of the replies to CONNECT when the default connect fails. They observe one session from outside: the client
// gets exactly one reply, with the status that fits the reason, and onError gets one error that names the reason.
// Source of all of them: issue #19. What determines the results is the list of errors and replies in the documentation
// of Options.Connect.

// expectConnectFails requests a CONNECT and checks the only reply and the only error.
func expectConnectFails(t *testing.T, socks5 *SOCKS5, request []byte, status commandStatus, reason error) {
	t.Helper()
	s := startSession(t, socks5.Handle, clientKinds[0].wrap)
	s.greet()
	s.send(request...)
	s.expectReply(status)
	s.expectOneError(reason)
	s.expectNoFurtherReply()
}

// CONNECT to a domain name that cannot be resolved gets the reply X'04' (host unreachable), and onError gets an error
// that matches ErrHostUnreachable. It does not matter why there is no address: the name does not exist, the resolver
// fails or gives up by itself, or the name has a form that no host can have.
// Reason: the client learns that this host cannot be reached and not just that something has failed.
// Source: issue #19 for a failure of the DNS, the other cases follow: BIND treats every failure alike (issue #8).
func TestConnect_unresolvableName(t *testing.T) {
	t.Run("unknown name", func(t *testing.T) {
		answerNames(t) // the answer has no address
		expectConnectFails(t, newSOCKS5(t, Options{}), connectToDomain("no-such-host.example"),
			hostUnreachable, ErrHostUnreachable)
	})

	for name, failure := range map[string]error{
		"resolver fails":              errors.New("no route to the name server"),
		"resolver gives up by itself": os.ErrDeadlineExceeded,
	} {
		t.Run(name, func(t *testing.T) {
			previous := net.DefaultResolver
			t.Cleanup(func() { net.DefaultResolver = previous })
			net.DefaultResolver = &net.Resolver{
				PreferGo: true,
				Dial:     func(context.Context, string, string) (net.Conn, error) { return nil, failure },
			}
			expectConnectFails(t, newSOCKS5(t, Options{}), connectToDomain("some-host.example"),
				hostUnreachable, ErrHostUnreachable)
		})
	}

	for _, name := range []string{"no[host", "no host", "no:host"} {
		t.Run("malformed name "+name, func(t *testing.T) {
			answerNames(t)
			expectConnectFails(t, newSOCKS5(t, Options{}), connectToDomain(name), hostUnreachable, ErrHostUnreachable)
		})
	}
}

// If the operating system fails to connect, the reply names the reason as far as SOCKS5 has a status for it:
//   - X'03' network unreachable, X'04' host unreachable, X'05' connection refused,
//   - X'06' (TTL expired) if the system gives the attempt up because nobody answers (ETIMEDOUT). This is the same reply
//     as for an expired ConnectTimeout, because the client sees the same: no answer in time.
//   - X'01' (general failure) for any other error.
//
// onError gets an error that matches the corresponding one of package proxyme, or the one of the system for X'01'.
// Reason: the client can tell its user what is wrong or decide whether another attempt makes sense.
// Source: issue #19 for ETIMEDOUT, its status follows from issue #6. The other replies are as they were before.
func TestConnect_failureOfSystem(t *testing.T) {
	for _, tt := range []struct {
		failure error
		status  commandStatus
		reason  error
	}{
		{syscall.ENETUNREACH, networkUnreachable, ErrNetworkUnreachable},
		{syscall.EHOSTUNREACH, hostUnreachable, ErrHostUnreachable},
		{syscall.ECONNREFUSED, connectionRefused, ErrConnectionRefused},
		{syscall.ETIMEDOUT, ttlExpired, ErrTTLExpired},
		{syscall.EACCES, sockFailure, syscall.EACCES},
	} {
		t.Run(tt.failure.Error(), func(t *testing.T) {
			socks5 := newSOCKS5(t, Options{})
			socks5.connect = defaultConnect(func(context.Context, string, string) (net.Conn, error) {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", tt.failure)}
			})
			expectConnectFails(t, socks5, commandTo(connect, tcpAddr("192.0.2.1", 80)), tt.status, tt.reason)
		})
	}
}
