package proxyme

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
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
//
// Each session runs in a bubble of testing/synctest over connections in memory, so a limit has the size that users have
// and is measured exactly, and time.Sleep only passes time on the fake clock. All tests are meant to be run with -race.

// forEachMemoryClient runs the test in parallel for every kind of client connection, each in a bubble of its own.
func forEachMemoryClient(t *testing.T, test func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser)) {
	t.Helper()
	forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		synctest.Test(t, func(t *testing.T) { test(t, wrap) })
	})
}

// A client that has not sent its complete command within HandshakeTimeout after the start of Handle
// is disconnected, and Handle returns. The limit covers greeting, authentication and command together,
// also if the client keeps sending single bytes.
// Reason: one silent or slow client must not hold a socket and a goroutine forever. A limit per read or
// per stage would let a slow client go on.
// Source: follows from issue #6.
func TestHandshakeTimeout_disconnectsClientWithoutCommand(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		act func(s *session) // takes no time
	}{
		"silent":                {func(*session) {}},
		"stops in the greeting": {func(s *session) { s.send(protoVersion) }},
		"stops in the authentication": {func(s *session) {
			s.send(protoVersion, 1, uint8(typeLogin))
			s.receive(2)
			s.send(subnVersion, 4, 'u')
		}},
		"stops before the command": {func(s *session) { s.greet() }},
		"stops in the command": {func(s *session) {
			s.greet()
			s.send(protoVersion, uint8(connect), 0)
		}},
		"sends single bytes": {func(s *session) {
			s.send(protoVersion, 255)
			_ = s.client.SetWriteDeadline(time.Time{})
			ended := make(chan struct{})
			s.t.Cleanup(func() { <-ended })
			go func() {
				defer close(ended)
				for range 255 {
					time.Sleep(7 * time.Second) // does not divide the limit, so no byte comes at the moment when it expires
					if _, err := s.client.Write([]byte{uint8(typeNoAuth)}); err != nil {
						return
					}
				}
			}()
		}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				operations := NewMockOperations(gomock.NewController(t))
				svc := &SOCKS5{
					auth: map[authMethod]authHandler{
						typeNoAuth: &noAuth{},
						typeLogin:  &usernameAuth{authenticator: func([]byte, []byte) error { return nil }},
					},
					connect:          operations.Connect,
					listen:           operations.Listen,
					resolve:          operations.Resolve,
					handshakeTimeout: DefaultHandshakeTimeout,
				}

				s := startMemorySession(t, svc.Handle, wrap)
				tt.act(s)
				expectAfter(t, DefaultHandshakeTimeout, func() {
					s.expectOneError(os.ErrDeadlineExceeded)
					expectDisconnected(t, "client", s.client.(*memoryConn))
				})
			})
		})
	}
}

// The same promise for a client that stays below the limit in each stage, but not in all of them together.
func TestHandshakeTimeout_coversAllStagesTogether(t *testing.T) {
	t.Parallel()
	const pause = 14 * time.Second // before the greeting and the credentials; the command would come after 42 s

	forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		operations := NewMockOperations(gomock.NewController(t))
		svc := &SOCKS5{
			auth: map[authMethod]authHandler{
				typeLogin: &usernameAuth{authenticator: func([]byte, []byte) error { return nil }},
			},
			connect:          operations.Connect,
			listen:           operations.Listen,
			resolve:          operations.Resolve,
			handshakeTimeout: DefaultHandshakeTimeout,
		}

		s := startMemorySession(t, svc.Handle, wrap)
		time.Sleep(pause)
		s.send(protoVersion, 1, uint8(typeLogin))
		s.receive(2)
		time.Sleep(pause)
		s.send(credentials("user", "pass")...)
		s.receive(2)
		expectAfter(t, DefaultHandshakeTimeout-2*pause, func() { s.expectOneError(os.ErrDeadlineExceeded) })
	})
}

// HandshakeTimeout, ConnectTimeout and BindTimeout limit only their own phase. A client that needs some time,
// but less than the limits, gets its session, and the session goes on after the limits have passed.
// Reason: the limits are for clients and servers that do not answer, not for the length of a session.
// Source: follows from issue #6.
func TestLimits_doNotEndSessionThatMetThem(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		command commandType
		delay   time.Duration // until the remote side is there
	}{
		"CONNECT": {connect, DefaultConnectTimeout - time.Nanosecond},
		"BIND":    {bind, DefaultBindTimeout - time.Nanosecond},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				remote := newRemoteSide(t, tt.command)
				remote.delay = tt.delay
				svc := &SOCKS5{
					auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect:          remote.operations.Connect,
					listen:           remote.operations.Listen,
					resolve:          remote.operations.Resolve,
					handshakeTimeout: DefaultHandshakeTimeout,
					connectTimeout:   DefaultConnectTimeout,
					bindTimeout:      DefaultBindTimeout,
				}

				s := startMemorySession(t, svc.Handle, wrap)
				time.Sleep(DefaultHandshakeTimeout / 2)
				s.greet()
				time.Sleep(DefaultHandshakeTimeout/2 - time.Nanosecond)
				server := remote.relay(s)

				time.Sleep(24 * time.Hour)
				expectRelayed(t, s.client, server)
				expectRelayed(t, server, s.client)
			})
		})
	}
}

// If the default connect has no connection within ConnectTimeout, name resolution included, the client gets
// the reply X'06' (TTL expired), and Handle returns.
// Reason: the limit of the operating system is minutes long.
// Source: follows from issue #6, the status was chosen by the agents.
//
// The handler comes from New, because New chooses the default connect. The limit is shorter than the time after which
// the resolver gives up by itself, which the settings of the system determine.
func TestConnectTimeout_limitsNameResolution(t *testing.T) {
	t.Parallel()
	const limit = time.Second

	forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		endLookups(t)
		svc, err := New(Options{AllowNoAuth: true, ConnectTimeout: limit})
		require.NoError(t, err)

		s := startMemorySession(t, svc.Handle, wrap)
		s.greet()
		s.send(connectToDomain(ownName(t, hangingName))...)
		expectAfter(t, limit, func() {
			s.expectReply(ttlExpired)
			s.expectOneError(os.ErrDeadlineExceeded)
		})
	})
}

// ConnectTimeout does not apply to Options.Connect, this function sets its own limits.
// Reason: the documentation of Connect leaves the limits to that function. A default limit must not cut off
// a tunnel that needs longer.
// Source: chosen by the agents in issue #6.
//
// The handler comes from New, because New tells the two kinds of connect apart.
func TestConnectTimeout_doesNotApplyToCustomConnect(t *testing.T) {
	t.Parallel()

	for name, limit := range map[string]time.Duration{"default limit": 0, "own limit": time.Second} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				remote := newRemoteSide(t, connect)
				remote.delay = 24 * time.Hour
				svc, err := New(Options{
					AllowNoAuth:    true,
					ConnectTimeout: limit,
					Connect: func(addressType int, addr []byte, port int) (net.Conn, error) {
						return remote.operations.Connect(context.Background(), addressType, addr, port)
					},
				})
				require.NoError(t, err)

				s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
				s.greet()
				expectRelayed(t, s.client, remote.relay(s))
			})
		})
	}
}

// If no incoming connection arrives within BindTimeout after the first BIND reply, the listener is closed,
// the client gets a second reply X'06' (TTL expired), and Handle returns. The listener may be one without deadlines.
// Reason: the port and the goroutine must be released.
// Source: follows from issue #6, the status was chosen by the agents.
func TestBindTimeout_releasesPort(t *testing.T) {
	t.Parallel()

	forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		operations, listener := listening(t)
		svc := &SOCKS5{
			auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
			connect:          operations.Connect,
			listen:           operations.Listen,
			resolve:          operations.Resolve,
			handshakeTimeout: DefaultHandshakeTimeout,
			bindTimeout:      DefaultBindTimeout,
		}

		s := startMemoryBind(t, svc.Handle, wrap, commandTo(bind, localPeer))
		s.expectReply(succeeded)
		expectAfter(t, DefaultBindTimeout, func() {
			s.expectReply(ttlExpired)
			s.expectOneError(os.ErrDeadlineExceeded)
			require.True(t, isClosed(listener.closed), "the BIND listener is still open")
		})
	})
}

// If no byte passes in either direction for IdleTimeout during relaying, both connections are closed,
// and Handle returns.
// Reason: an abandoned session must not stay forever.
// Source: follows from issue #6.
func TestIdleTimeout_closesSilentSession(t *testing.T) {
	t.Parallel()

	for name, command := range relayCommands {
		for _, kind := range clientKinds {
			tunnel{command: command, client: kind.wrap}.run(t, name+", "+kind.name, func(t *testing.T, o tunnel) {
				s := o.open(t)
				time.Sleep(DefaultIdleTimeout / 2) // the limit counts from the last byte
				expectRelayed(t, s.client, s.server)
				expectRelayed(t, s.server, s.client)

				expectAfter(t, DefaultIdleTimeout, func() {
					s.expectOneError(os.ErrDeadlineExceeded)
					s.expectReleased()
				})
				s.expectClosed()
				expectClosed(t, "remote server", s.server)
			})
		}
	}
}

// The same promise if there is data, but the client does not take it: then no byte passes either.
func TestIdleTimeout_closesSessionThatIsStuck(t *testing.T) {
	t.Parallel()

	for _, kind := range clientKinds {
		tunnel{command: connect, client: kind.wrap}.run(t, kind.name, func(t *testing.T, o tunnel) {
			s := o.open(t)
			go func() {
				data := make([]byte, 1<<20)
				for {
					if _, err := s.server.Write(data); err != nil {
						return
					}
				}
			}()

			expectAfter(t, DefaultIdleTimeout, func() { s.expectOneError(os.ErrDeadlineExceeded) })
		})
	}
}

// A session in which bytes pass in at least one direction, with pauses shorter than IdleTimeout, goes on,
// however long it lasts and even if the other direction is silent.
// Reason: the limit is about idle sessions, not about the length of a session. A long download has only one direction.
// Source: follows from issue #6.
func TestIdleTimeout_keepsSessionWithTrafficInOneDirection(t *testing.T) {
	t.Parallel()

	for name, upload := range map[string]bool{"download": false, "upload": true} {
		for _, kind := range clientKinds {
			tunnel{command: connect, client: kind.wrap}.run(t, name+", "+kind.name, func(t *testing.T, o tunnel) {
				s := o.open(t)
				from, to := s.ends(upload)

				for range 24 {
					time.Sleep(DefaultIdleTimeout - time.Nanosecond)
					expectRelayed(t, from, to)
				}
				expectRelayed(t, to, from)
			})
		}
	}
}

// A portion of data that the receiving side is slow to accept counts for IdleTimeout when all of it is accepted: if nothing
// follows, the session goes on for IdleTimeout from this moment, and then ends as every silent session. So a portion that
// is sent at 0:00 and taken at 0:40 keeps a session with a limit of 1 h until 1:40. This holds in both directions, for
// every kind of client and with GSSAPI.
// Reason: a slow receiver is not an idle session.
// Source: the owner in issue #36, and the documentation of IdleTimeout.
//
// What happens if the receiving side takes only a part, or nothing at all, is not a promise of this test.
func TestIdleTimeout_countsFromWhenPortionIsTaken(t *testing.T) {
	t.Parallel()

	type args struct {
		// pauses are the times between the sending and the moments when the receiving side takes something: a byte each
		// time, and the last time all the rest. Together they are shorter than the limit.
		pauses []time.Duration
	}
	tests := map[string]struct {
		args args
	}{
		"within the limit":      {args{[]time.Duration{40 * time.Minute}}},
		"just before the limit": {args{[]time.Duration{DefaultIdleTimeout - time.Nanosecond}}},
		"in two parts":          {args{[]time.Duration{20 * time.Minute, 20 * time.Minute}}},
	}

	test := func(t *testing.T, o tunnel, upload bool, args args) {
		s := o.open(t)
		from, to := s.ends(upload)
		data := []byte("data")
		// What the receiving side takes are the bytes on its connection, with GSSAPI a whole message.
		raw, portion := net.Conn(to), data
		if client, ok := to.(*gssClient); ok {
			raw, portion = client.Conn, gssMessage(gssEncapsulation, mask(data))
		}

		expectAfter(t, 0, func() { // the proxy has read the portion at once
			_, err := from.Write(data)
			require.NoError(t, err)
		})
		var got []byte
		for i, pause := range args.pauses {
			time.Sleep(pause)
			size := 1
			if i == len(args.pauses)-1 {
				size = len(portion) - len(got)
			}
			got = append(got, receive(t, raw, size)...)
		}
		require.Equal(t, portion, got)

		expectAfter(t, DefaultIdleTimeout, func() {
			s.expectOneError(os.ErrDeadlineExceeded)
			s.expectReleased()
		})
	}

	for name, tt := range tests {
		for commandName, command := range relayCommands {
			for directionName, upload := range map[string]bool{"download": false, "upload": true} {
				for _, kind := range waitKinds() {
					tunnel{command: command, client: kind.wrap, gss: kind.gss}.run(t,
						name+", "+commandName+", "+directionName+", "+kind.name,
						func(t *testing.T, o tunnel) { test(t, o, upload, tt.args) })
				}
			}
		}
	}
}

// The wait for a client that does not take a reply to its command is limited by HandshakeTimeout, counted from
// the start of the reply. Then the client connection is closed, and Handle returns.
// Reason: otherwise one unlimited wait would remain.
// Source: chosen by the agents in issue #6.
func TestHandshakeTimeout_limitsWaitForClientToTakeReply(t *testing.T) {
	t.Parallel()

	const delay = 20 * time.Second // before the reply that the client does not take, it does not count for the limit
	errRefused := errors.New("refused by the test")

	type args struct {
		command commandType
		taken   int // how many bytes of the reply the client takes, one every 7 s
	}
	type mockSet struct {
		operations *MockOperations
		// reach brings the session to the reply that the client does not take.
		reach func(s *session)
	}
	// arrives is for a command that succeeds after the delay.
	arrives := func(t *testing.T, args args) mockSet {
		remote := newRemoteSide(t, args.command)
		remote.delay = delay
		return mockSet{remote.operations, func(s *session) {
			if args.command == bind {
				s.expectReply(succeeded)
			}
			remote.arrive()
		}}
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T, args args) mockSet
		want       []error // what onError gets
	}{
		"CONNECT, success": {args{command: connect}, arrives, []error{os.ErrDeadlineExceeded}},
		"CONNECT, failure": {
			args: args{command: connect},
			setupMocks: func(t *testing.T, _ args) mockSet {
				operations := NewMockOperations(gomock.NewController(t))
				operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					DoAndReturn(func(context.Context, int, []byte, int) (net.Conn, error) {
						time.Sleep(delay)
						return nil, errRefused
					})
				return mockSet{operations, func(*session) { time.Sleep(delay) }}
			},
			want: []error{errRefused, os.ErrDeadlineExceeded},
		},
		"BIND, first reply": {
			args: args{command: bind},
			setupMocks: func(t *testing.T, _ args) mockSet {
				operations, listener := NewMockOperations(gomock.NewController(t)), newPeerListener()
				t.Cleanup(func() { _ = listener.Close() }) // as in listening
				operations.EXPECT().Listen().DoAndReturn(func() (net.Listener, error) {
					time.Sleep(delay)
					return listener, nil
				})
				return mockSet{operations, func(*session) { time.Sleep(delay) }}
			},
			want: []error{os.ErrDeadlineExceeded},
		},
		"BIND, second reply": {args{command: bind}, arrives, []error{os.ErrDeadlineExceeded}},
		"taken byte by byte": {args{command: connect, taken: 3}, arrives, []error{os.ErrDeadlineExceeded}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				ms := tt.setupMocks(t, tt.args)
				svc := &SOCKS5{
					auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect:          ms.operations.Connect,
					listen:           ms.operations.Listen,
					resolve:          ms.operations.Resolve,
					handshakeTimeout: DefaultHandshakeTimeout,
				}

				s := startMemorySession(t, svc.Handle, wrap)
				s.greet()
				s.send(commandTo(tt.args.command, localPeer)...)
				ms.reach(s)
				start := time.Now()
				for range tt.args.taken {
					time.Sleep(7 * time.Second)
					s.receive(1)
				}

				expectAfter(t, DefaultHandshakeTimeout-time.Since(start), func() {
					errs := s.expectReturn()
					require.Len(t, errs, len(tt.want), "calls of onError")
					for _, want := range tt.want {
						got := slices.ContainsFunc(errs, func(err error) bool { return errors.Is(err, want) })
						require.True(t, got, "onError got %q, want also %q", errs, want)
					}
					expectDisconnected(t, "client", s.client.(*memoryConn))
				})
			})
		})
	}
}

// The same promise from the other side: each reply has the whole limit for itself, whatever time has passed before.
func TestHandshakeTimeout_startsAgainForEachReply(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		command commandType
		delay   time.Duration // until the remote side is there
	}{
		"after a long connect": {connect, 2 * DefaultHandshakeTimeout},
		"two slow replies":     {bind, 0},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				remote := newRemoteSide(t, tt.command)
				remote.delay = tt.delay
				remote.slowClient = DefaultHandshakeTimeout - time.Nanosecond
				svc := &SOCKS5{
					auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect:          remote.operations.Connect,
					listen:           remote.operations.Listen,
					resolve:          remote.operations.Resolve,
					handshakeTimeout: DefaultHandshakeTimeout,
				}

				s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
				s.greet()
				expectRelayed(t, s.client, remote.relay(s))
			})
		})
	}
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
	t.Parallel()

	type limits struct{ handshake, connect, bind, idle time.Duration }
	type args struct {
		opts limits
	}
	defaults := limits{30 * time.Second, 30 * time.Second, 2 * time.Minute, time.Hour}

	tests := map[string]struct {
		args args
		want limits
	}{
		"zero: default": {args{limits{}}, defaults},
		"set":           {args{limits{1, 2, 3, 4}}, limits{1, 2, 3, 4}},
		"negative: off": {args{limits{-1, -2, -3, -4}}, limits{}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			svc, err := New(Options{
				AllowNoAuth:      true,
				HandshakeTimeout: tt.args.opts.handshake,
				ConnectTimeout:   tt.args.opts.connect,
				BindTimeout:      tt.args.opts.bind,
				IdleTimeout:      tt.args.opts.idle,
			})
			require.NoError(t, err)

			// In SOCKS5 a limit that is zero or negative is off.
			require.Equal(t, tt.want, limits{
				max(svc.handshakeTimeout, 0), max(svc.connectTimeout, 0), max(svc.bindTimeout, 0), max(svc.idleTimeout, 0),
			})
		})
	}

	t.Run("documented defaults", func(t *testing.T) {
		t.Parallel()
		require.Equal(t, defaults,
			limits{DefaultHandshakeTimeout, DefaultConnectTimeout, DefaultBindTimeout, DefaultIdleTimeout})
	})
}

// A negative limit is off, see TestNew_limits: no phase of the session ends because of it.
func TestLimits_negativeDoesNotEndSession(t *testing.T) {
	t.Parallel()
	const pause = 24 * time.Hour // in each phase

	for name, command := range relayCommands {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				remote := newRemoteSide(t, command)
				remote.delay, remote.slowClient = pause, pause
				svc := &SOCKS5{
					auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect:          remote.operations.Connect,
					listen:           remote.operations.Listen,
					resolve:          remote.operations.Resolve,
					handshakeTimeout: -1,
					connectTimeout:   -1,
					bindTimeout:      -1,
					idleTimeout:      -1,
				}

				s := startMemorySession(t, svc.Handle, wrap)
				time.Sleep(pause)
				s.greet()
				time.Sleep(pause)
				server := remote.relay(s)
				time.Sleep(pause)
				expectRelayed(t, s.client, server)
				expectRelayed(t, server, s.client)
			})
		})
	}
}
