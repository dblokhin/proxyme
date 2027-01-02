package proxyme

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// Requirements for reading from a client that has authenticated by GSSAPI: how the client divides its data into
// encapsulated messages does not show.
//
// What determines the results: RFC 1961, which the README promises, encapsulates the SOCKS traffic and gives the borders
// of its messages no meaning. So everything is as without GSSAPI, where TCP has no such borders either.
//
// Source of all of them: follows from issue #11.

// gssSession is a session after the GSSAPI negotiation.
type gssSession struct {
	*session          // its client sends and receives data in GSSAPI messages
	raw      net.Conn // the client's end without GSSAPI
}

func startGSSSession(t *testing.T, opts Options) gssSession {
	t.Helper()
	opts.GSSAPI = func() (GSSAPI, error) { return maskGSSAPI{}, nil }
	s := startSession(t, newSOCKS5(t, opts).Handle, func(c net.Conn) io.ReadWriteCloser { return c })
	s.greetGSS()
	raw := s.client
	s.client = &gssClient{Conn: raw}
	return gssSession{s, raw}
}

// sendMessages sends each part in a message of its own.
func (s gssSession) sendMessages(parts ...[]byte) {
	s.t.Helper()
	_ = s.raw.SetWriteDeadline(time.Now().Add(patience))
	for _, part := range parts {
		if _, err := s.raw.Write(gssMessage(gssEncapsulation, mask(part))); err != nil {
			s.t.Fatalf("client write: %v", err)
		}
	}
}

// A command is understood however it is divided into messages: all of it in one, a message for each byte, any division
// in two, with messages without data in between. This holds for every type of address.
// Reason: the proxy reads the command field by field, and this must not show.
func TestGSSRead_commandInAnyMessages(t *testing.T) {
	const port = 80

	ip6 := net.ParseIP("2001:db8::1")
	command := func(addrType addressType, addr ...byte) []byte {
		return append(append([]byte{protoVersion, uint8(connect), 0, uint8(addrType)}, addr...), 0, port)
	}

	tests := []struct {
		name     string
		command  []byte
		addrType addressType
		addr     []byte
	}{
		{"IPv4", command(ipv4, 127, 0, 0, 1), ipv4, []byte{127, 0, 0, 1}},
		{"IPv6", command(ipv6, ip6...), ipv6, ip6},
		{"domain name", connectToDomain("name.example"), domainName, []byte("name.example")},
	}

	for _, tt := range tests {
		divisions := map[string][][]byte{"one message": {tt.command}}
		for _, b := range tt.command {
			divisions["a message for each byte"] = append(divisions["a message for each byte"], []byte{b})
			divisions["messages without data"] = append(divisions["messages without data"], nil, []byte{b})
		}
		for i := 1; i < len(tt.command); i++ {
			divisions[fmt.Sprintf("two messages, %d bytes first", i)] = [][]byte{tt.command[:i], tt.command[i:]}
		}

		for name, parts := range divisions {
			t.Run(tt.name+", "+name, func(t *testing.T) {
				t.Parallel()
				type target struct {
					addrType, port int
					addr           string
				}
				got := make(chan target, 1)
				s := startGSSSession(t, Options{Connect: func(addrType int, addr []byte, port int) (net.Conn, error) {
					got <- target{addrType, port, string(addr)}
					return nil, ErrHostUnreachable
				}})

				s.sendMessages(parts...)
				s.expectReply(hostUnreachable)
				if got, want := <-got, (target{int(tt.addrType), port, string(tt.addr)}); got != want {
					t.Errorf("connect to %q, want %q", got, want)
				}
			})
		}
	}
}

// Data that the client sends in the same message as its command reaches the other side first, then what it sends later,
// each byte once and in order. This holds for CONNECT and for BIND.
// Reason: a client that sends without waiting for the reply must not lose data. Without GSSAPI it does not.
func TestGSSRead_dataAfterCommandInSameMessage(t *testing.T) {
	for _, size := range []int{1, 32 << 10, 60_000} {
		early, late := pattern(size), []byte("late")

		t.Run(fmt.Sprintf("CONNECT, %d bytes", size), func(t *testing.T) {
			t.Parallel()
			ls := listenLocal(t)
			s := startGSSSession(t, Options{})
			s.sendMessages(append(commandTo(connect, ls.Addr().(*net.TCPAddr)), early...))
			s.expectReply(succeeded)
			expectEarlyThenLate(t, s, accept(t, ls), early, late)
		})

		t.Run(fmt.Sprintf("BIND, %d bytes", size), func(t *testing.T) {
			t.Parallel()
			s := startGSSSession(t, Options{})
			s.sendMessages(append(commandTo(bind, localPeer), early...))
			peer, err := net.Dial("tcp", s.expectReply(succeeded).String())
			if err != nil {
				t.Fatalf("dial the BIND address: %v", err)
			}
			t.Cleanup(func() { _ = peer.Close() })
			s.expectReply(succeeded)
			expectEarlyThenLate(t, s, peer, early, late)
		})
	}
}

func expectEarlyThenLate(t *testing.T, s gssSession, remote net.Conn, early, late []byte) {
	t.Helper()
	if got := receive(t, remote, len(early)); !bytes.Equal(got, early) {
		t.Fatalf("the remote side got %d bytes that differ from the sent ones", len(got))
	}
	if err := sendAndEnd(s.client.(endingConn), late); err != nil {
		t.Fatalf("send: %v", err)
	}
	expectStream(t, remote, late)
}

// While relaying, a message of the client may carry any amount of data up to the largest token of 65535 bytes. The other
// side gets all of it without a further message having to arrive, each byte once and in order, and after the last
// message the end of the stream. This holds with and without IdleTimeout.
// Reason: the size of the proxy's buffers must not show.
func TestGSSRead_relaysMessagesOfAnySize(t *testing.T) {
	const portion = 32 << 10 // what the proxy relays at once

	for limitName, limit := range map[string]time.Duration{"idle limit": 0, "no idle limit": -1} {
		for _, sizes := range [][]int{
			{1, 2, 3},
			{portion - 1, portion, portion + 1},
			{2*portion - 1, 2*portion - 1, 2*portion - 1},
			{2*portion - 1, 0, 1, portion + 1, 0},
		} {
			t.Run(fmt.Sprintf("%s, %v bytes", limitName, sizes), func(t *testing.T) {
				t.Parallel()
				ls := listenLocal(t)
				s := startGSSSession(t, Options{IdleTimeout: limit})
				s.sendMessages(commandTo(connect, ls.Addr().(*net.TCPAddr)))
				s.expectReply(succeeded)
				server := accept(t, ls)

				total := 0
				for _, size := range sizes {
					total += size
				}
				data := pattern(total)
				for _, size := range sizes {
					s.sendMessages(data[:size])
					if got := receive(t, server, size); !bytes.Equal(got, data[:size]) {
						t.Fatalf("the server got %d bytes that differ from the sent ones", size)
					}
					data = data[size:]
				}

				if err := s.client.(endingConn).CloseWrite(); err != nil {
					t.Fatalf("close write: %v", err)
				}
				expectStream(t, server, nil)
			})
		}
	}
}
