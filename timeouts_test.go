package proxyme

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// The tests of the time limits also hold these two promises, for every limit:
//
// An expired limit is reported to onError once, before Handle returns, by an error that matches
// os.ErrDeadlineExceeded.
// Reason: the program can tell an expired limit from other failures, by one rule and without a new error type.
//
// The limits work the same for a client connection that is not a net.Conn and for one that overwrites
// deadlines. Its Close has to unblock a running Read and Write.
// Reason: Handle accepts any io.ReadWriteCloser, and proxyme-server passes a connection with its own deadlines.
//
// Source of both: chosen by the agents in issue #6.

// shortLimit is a limit that a test waits for.
const shortLimit = 200 * time.Millisecond

// A client that has not sent its complete command within HandshakeTimeout after the start of Handle
// is disconnected, and Handle returns. The limit covers greeting, authentication and command together,
// also if the client keeps sending single bytes.
// Reason: one silent or slow client must not hold a socket and a goroutine forever. A limit per read or
// per stage would let a slow client go on.
// Source: follows from issue #6.
func TestHandshakeTimeout_disconnectsClientWithoutCommand(t *testing.T) {
	login := func([]byte, []byte) error { return nil }

	tests := []struct {
		name string
		act  func(s *session)
	}{
		{"silent", func(*session) {}},
		{"stops in the greeting", func(s *session) { s.send(protoVersion) }},
		{"stops in the authentication", func(s *session) {
			s.send(protoVersion, 1, uint8(typeLogin))
			s.receive(2)
			s.send(subnVersion, 4, 'u')
		}},
		{"stops before the command", func(s *session) { s.greet() }},
		{"stops in the command", func(s *session) {
			s.greet()
			s.send(protoVersion, uint8(connect), 0)
		}},
		{"sends single bytes", func(s *session) {
			s.send(protoVersion, 255)
			go func() {
				for range 255 {
					time.Sleep(shortLimit / 5)
					if _, err := s.client.Write([]byte{uint8(typeNoAuth)}); err != nil {
						return
					}
				}
			}()
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				socks5 := newSOCKS5(t, Options{Authenticate: login, HandshakeTimeout: shortLimit})
				s := startSession(t, socks5.Handle, wrap)
				tt.act(s)

				s.expectOneError(os.ErrDeadlineExceeded)
				s.expectNotBefore(shortLimit)
				s.expectClosed()
			})
		})
	}
}

// The same promise for a client that stays below the limit in each stage, but not in all of them together.
func TestHandshakeTimeout_coversAllStagesTogether(t *testing.T) {
	forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		target := listenLocal(t).Addr().(*net.TCPAddr)
		socks5 := newSOCKS5(t, Options{HandshakeTimeout: shortLimit})
		s := startSession(t, socks5.Handle, wrap)

		time.Sleep(shortLimit * 6 / 10)
		_, _ = s.client.Write([]byte{protoVersion, 1, uint8(typeNoAuth)})
		time.Sleep(shortLimit * 6 / 10)
		_, _ = s.client.Write(commandTo(connect, target))

		s.expectOneError(os.ErrDeadlineExceeded)
	})
}

// HandshakeTimeout, ConnectTimeout and BindTimeout limit only their own phase. A client that needs some time,
// but less than the limits, gets its session, and the session goes on after the limits have passed.
// Reason: the limits are for clients and servers that do not answer, not for the length of a session.
// Source: follows from issue #6.
func TestLimits_doNotEndSessionThatMetThem(t *testing.T) {
	const limit = 600 * time.Millisecond

	for name, command := range map[string]commandType{"CONNECT": connect, "BIND": bind} {
		t.Run(name, func(t *testing.T) {
			forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				socks5 := newSOCKS5(t, Options{
					HandshakeTimeout: limit,
					ConnectTimeout:   limit,
					BindTimeout:      limit,
				})
				s := startSession(t, socks5.Handle, wrap)
				time.Sleep(limit / 10)
				s.greet()
				time.Sleep(limit / 10)
				remote := s.relay(command)

				time.Sleep(limit * 3 / 2)
				expectRelayed(t, s.client, remote)
				expectRelayed(t, remote, s.client)
			})
		})
	}
}

// If the default connect has no connection within ConnectTimeout, name resolution included, the client gets
// the reply X'06' (TTL expired), and Handle returns.
// Reason: the limit of the operating system is minutes long.
// Source: follows from issue #6, the status was chosen by the agents.
func TestConnectTimeout_limitsNameResolution(t *testing.T) {
	hangResolver(t)

	forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		socks5 := newSOCKS5(t, Options{ConnectTimeout: shortLimit})
		s := startSession(t, socks5.Handle, wrap)
		s.greet()
		s.send(connectToDomain(hangingName)...)

		s.expectReply(ttlExpired)
		s.expectOneError(os.ErrDeadlineExceeded)
		s.expectNotBefore(shortLimit)
	})
}

// ConnectTimeout does not apply to Options.Connect, this function sets its own limits.
// Reason: the documentation of Connect leaves the limits to that function. A default limit must not cut off
// a tunnel that needs longer.
// Source: chosen by the agents in issue #6.
func TestConnectTimeout_doesNotApplyToCustomConnect(t *testing.T) {
	target := listenLocal(t)
	socks5 := newSOCKS5(t, Options{
		ConnectTimeout: shortLimit / 4,
		Connect: func(int, []byte, int) (net.Conn, error) {
			time.Sleep(shortLimit)
			return net.Dial("tcp", target.Addr().String())
		},
	})
	s := startSession(t, socks5.Handle, clientKinds[0].wrap)
	s.greet()
	s.send(commandTo(connect, target.Addr().(*net.TCPAddr))...)

	s.expectReply(succeeded)
	expectRelayed(t, s.client, accept(t, target))
}

// If no incoming connection arrives within BindTimeout after the first BIND reply, the listener is closed,
// the client gets a second reply X'06' (TTL expired), and Handle returns. The listener may be one without deadlines.
// Reason: the port and the goroutine must be released.
// Source: follows from issue #6, the status was chosen by the agents.
func TestBindTimeout_releasesPort(t *testing.T) {
	forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		listen, ls := listenOnce(t)
		socks5 := newSOCKS5(t, Options{Listen: listen, BindTimeout: shortLimit})
		s := startSession(t, socks5.Handle, wrap)
		s.greet()
		s.send(commandTo(bind, localPeer)...)

		s.expectReply(succeeded)
		s.expectReply(ttlExpired)
		s.expectOneError(os.ErrDeadlineExceeded)
		s.expectNotBefore(shortLimit)
		expectListenerClosed(t, ls)
	})
}

// If no byte passes in either direction for IdleTimeout during relaying, both connections are closed,
// and Handle returns.
// Reason: an abandoned session must not stay forever.
// Source: follows from issue #6.
func TestIdleTimeout_closesSilentSession(t *testing.T) {
	for name, command := range map[string]commandType{"CONNECT": connect, "BIND": bind} {
		t.Run(name, func(t *testing.T) {
			forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				socks5 := newSOCKS5(t, Options{IdleTimeout: shortLimit})
				s := startSession(t, socks5.Handle, wrap)
				s.greet()
				remote := s.relay(command)
				expectRelayed(t, s.client, remote)
				expectRelayed(t, remote, s.client)

				s.expectOneError(os.ErrDeadlineExceeded)
				s.expectNotBefore(shortLimit)
				s.expectClosed()
				expectClosed(t, "remote server", remote)
			})
		})
	}
}

// The same promise if there is data, but the client does not take it: then no byte passes either.
func TestIdleTimeout_closesSessionThatIsStuck(t *testing.T) {
	forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		socks5 := newSOCKS5(t, Options{IdleTimeout: shortLimit})
		s := startSession(t, socks5.Handle, wrap)
		s.greet()
		remote := s.relay(connect)
		go func() {
			data := make([]byte, 1<<20)
			for {
				if _, err := remote.Write(data); err != nil {
					return
				}
			}
		}()

		s.expectOneError(os.ErrDeadlineExceeded)
	})
}

// A session in which bytes pass in at least one direction, with pauses shorter than IdleTimeout, goes on,
// however long it lasts and even if the other direction is silent.
// Reason: the limit is about idle sessions, not about the length of a session. A long download has only one direction.
// Source: follows from issue #6.
func TestIdleTimeout_keepsSessionWithTrafficInOneDirection(t *testing.T) {
	const limit = 400 * time.Millisecond

	for _, direction := range []string{"download", "upload"} {
		t.Run(direction, func(t *testing.T) {
			forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				socks5 := newSOCKS5(t, Options{IdleTimeout: limit})
				s := startSession(t, socks5.Handle, wrap)
				s.greet()
				from, to := s.relay(connect), s.client
				if direction == "upload" {
					from, to = to, from
				}

				for start := time.Now(); time.Since(start) < 3*limit; time.Sleep(limit / 8) {
					expectRelayed(t, from, to)
				}
				expectRelayed(t, to, from)
			})
		})
	}
}

// The wait for a client that does not take a reply to its command is limited by HandshakeTimeout, counted from
// the start of the reply. Then the client connection is closed, and Handle returns.
// Reason: otherwise one unlimited wait would remain.
// Source: chosen by the agents in issue #6.
func TestHandshakeTimeout_limitsWaitForClientToTakeReply(t *testing.T) {
	errRefused := errors.New("refused by the test")

	tests := []struct {
		name string
		// reach brings the session to the reply that the client does not take.
		reach func(s *session, target *net.TCPAddr)
		// other errors than the expired limit that onError gets
		otherErrors int
		connectErr  error
	}{
		{name: "CONNECT, success", reach: func(s *session, target *net.TCPAddr) {
			s.send(commandTo(connect, target)...)
		}},
		{name: "CONNECT, failure", connectErr: errRefused, otherErrors: 1, reach: func(s *session, target *net.TCPAddr) {
			s.send(commandTo(connect, target)...)
		}},
		{name: "BIND, first reply", reach: func(s *session, _ *net.TCPAddr) {
			s.send(commandTo(bind, localPeer)...)
		}},
		{name: "BIND, second reply", reach: func(s *session, _ *net.TCPAddr) {
			s.send(commandTo(bind, localPeer)...)
			peer, err := net.Dial("tcp", s.expectReply(succeeded).String())
			if err != nil {
				s.t.Fatalf("dial the BIND address: %v", err)
			}
			s.t.Cleanup(func() { _ = peer.Close() })
		}},
		{name: "taken byte by byte", reach: func(s *session, target *net.TCPAddr) {
			s.send(commandTo(connect, target)...)
			for range 3 {
				time.Sleep(shortLimit / 5)
				s.receive(1)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				target := listenLocal(t).Addr().(*net.TCPAddr)
				opts := Options{HandshakeTimeout: shortLimit}
				if tt.connectErr != nil {
					opts.Connect = func(int, []byte, int) (net.Conn, error) { return nil, tt.connectErr }
				}
				s := startUnbufferedSession(t, newSOCKS5(t, opts).Handle, wrap)
				s.greet()
				tt.reach(s, target)

				expired, other := 0, 0
				for _, err := range s.expectReturn() {
					if errors.Is(err, os.ErrDeadlineExceeded) {
						expired++
					} else {
						other++
					}
				}
				if expired != 1 || other != tt.otherErrors {
					t.Fatalf("onError got %d expired limits and %d other errors, want 1 and %d",
						expired, other, tt.otherErrors)
				}
				s.expectNotBefore(shortLimit)
				s.expectClosed()
			})
		})
	}
}

// The same promise from the other side: each reply has the whole limit for itself, whatever time has passed before.
func TestHandshakeTimeout_startsAgainForEachReply(t *testing.T) {
	const limit = 600 * time.Millisecond

	t.Run("after a long connect", func(t *testing.T) {
		t.Parallel()
		target := listenLocal(t)
		socks5 := newSOCKS5(t, Options{
			HandshakeTimeout: limit,
			Connect: func(int, []byte, int) (net.Conn, error) {
				time.Sleep(limit * 3 / 2)
				return net.Dial("tcp", target.Addr().String())
			},
		})
		s := startUnbufferedSession(t, socks5.Handle, clientKinds[0].wrap)
		s.greet()
		s.send(commandTo(connect, target.Addr().(*net.TCPAddr))...)
		s.expectReply(succeeded)
		expectRelayed(t, s.client, accept(t, target))
	})

	t.Run("two slow replies", func(t *testing.T) {
		t.Parallel()
		socks5 := newSOCKS5(t, Options{HandshakeTimeout: limit})
		s := startUnbufferedSession(t, socks5.Handle, clientKinds[0].wrap)
		s.greet()
		s.send(commandTo(bind, localPeer)...)
		time.Sleep(limit * 6 / 10)
		peer, err := net.Dial("tcp", s.expectReply(succeeded).String())
		if err != nil {
			t.Fatalf("dial the BIND address: %v", err)
		}
		defer peer.Close()
		time.Sleep(limit * 6 / 10)
		s.expectReply(succeeded)
		expectRelayed(t, s.client, peer)
	})
}

// A limit that is zero in Options has its default: HandshakeTimeout 30 s, ConnectTimeout 30 s, BindTimeout 2 min,
// IdleTimeout 1 h. A limit that is set is used as it is.
// Reason: existing programs do not set the limits and must be protected without a change. 1 h is the value that
// proxyme-server uses, and it does not disturb quiet sessions such as SSH.
// Source: chosen by the agents in issue #6.
//
// A negative limit is off.
// Reason: programs that need to wait without a limit can do it.
// Source: chosen by the agents in issue #6.
func TestNew_limits(t *testing.T) {
	type limits struct{ handshake, connect, bind, idle time.Duration }

	tests := []struct {
		name       string
		opts, want limits
	}{
		{"zero: default", limits{}, limits{30 * time.Second, 30 * time.Second, 2 * time.Minute, time.Hour}},
		{"set", limits{1, 2, 3, 4}, limits{1, 2, 3, 4}},
		{"negative: off", limits{-1, -2, -3, -4}, limits{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSOCKS5(t, Options{
				HandshakeTimeout: tt.opts.handshake,
				ConnectTimeout:   tt.opts.connect,
				BindTimeout:      tt.opts.bind,
				IdleTimeout:      tt.opts.idle,
			})
			// In SOCKS5 a limit that is zero or negative is off.
			got := limits{
				max(s.handshakeTimeout, 0), max(s.connectTimeout, 0), max(s.bindTimeout, 0), max(s.idleTimeout, 0),
			}
			if got != tt.want {
				t.Errorf("limits %+v, want %+v", got, tt.want)
			}
		})
	}

	documented := limits{DefaultHandshakeTimeout, DefaultConnectTimeout, DefaultBindTimeout, DefaultIdleTimeout}
	if documented != tests[0].want {
		t.Errorf("documented defaults %+v, want %+v", documented, tests[0].want)
	}
}

// A negative limit is off, see TestNew_limits: no phase of the session ends because of it.
func TestLimits_negativeDoesNotEndSession(t *testing.T) {
	for name, command := range map[string]commandType{"CONNECT": connect, "BIND": bind} {
		t.Run(name, func(t *testing.T) {
			forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				socks5 := newSOCKS5(t, Options{
					HandshakeTimeout: -1,
					ConnectTimeout:   -1,
					BindTimeout:      -1,
					IdleTimeout:      -1,
				})
				s := startSession(t, socks5.Handle, wrap)
				time.Sleep(shortLimit / 4)
				s.greet()
				remote := s.relay(command)
				time.Sleep(shortLimit / 4)
				expectRelayed(t, s.client, remote)
				expectRelayed(t, remote, s.client)
			})
		})
	}
}
