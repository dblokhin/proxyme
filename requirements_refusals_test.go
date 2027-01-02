package proxyme

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// The tests of what the client and the owner of the server learn when a login or a command is refused. The reason of
// the refusal alone decides it: every client that speaks the protocol gets a reply, every refusal reaches onError, and
// neither a slow client nor a slow onError holds the session. A "refusal reply" is a reply to a command with a REP other
// than X'00', also the second reply of BIND.
// Source of all of them: issue #43. "Owner" and "chosen by the agents" in the comments refer to it.
//
// The sessions that depend on time run in a bubble of testing/synctest over connections in memory. So a limit is measured
// exactly, and time.Sleep only passes time on the fake clock. All tests are meant to be run with -race.

// limitOfRefusal is how long sending a refusal reply takes at most: RFC 1928 (section 6) demands that the connection
// is closed no more than 10 seconds after the failure.
const limitOfRefusal = 10 * time.Second

// recordedConn is the proxy's end of a client connection. It notes what the proxy does with it.
type recordedConn struct {
	*memoryConn
	mu       sync.Mutex
	writes   [][]byte
	readLast bool // a Read has begun after the last Write
}

func (c *recordedConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	c.readLast = true
	c.mu.Unlock()
	return c.memoryConn.Read(p)
}

func (c *recordedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes, c.readLast = append(c.writes, slices.Clone(p)), false
	c.mu.Unlock()
	return c.memoryConn.Write(p)
}

// record returns a wrapper of a client connection for startMemorySession, and where it puts the recordedConn.
func record(wrap func(net.Conn) io.ReadWriteCloser) (func(net.Conn) io.ReadWriteCloser, **recordedConn) {
	var conn *recordedConn
	return func(c net.Conn) io.ReadWriteCloser {
		conn = &recordedConn{memoryConn: c.(*memoryConn)}
		return wrap(conn)
	}, &conn
}

// errDenied is the error of Authenticate in these tests.
var errDenied = errors.New("denied by the test")

// authenticating returns functions whose Authenticate is called once and returns err. Any other call fails the test.
func authenticating(t *testing.T, called bool, err error) *MockAuthFunctions {
	t.Helper()
	functions := NewMockAuthFunctions(gomock.NewController(t))
	if called {
		functions.EXPECT().Authenticate(gomock.Any(), gomock.Any()).Return(err)
	}
	expectNoFurtherAuth(t, functions)
	return functions
}

func byPassword(functions *MockAuthFunctions) map[authMethod]authHandler {
	return map[authMethod]authHandler{typeLogin: &usernameAuth{authenticator: functions.Authenticate}}
}

// A request of RFC 1929 with an empty username, an empty password or both is refused like a wrong password: the client
// gets X'01' X'FF' in one Write and nothing else, and its connection is closed. Authenticate is not called. onError is
// called once, with the reason. One character is enough for Authenticate to decide.
// Reason: RFC 1929 demands a reply that reports the failure. Without it the client sees only a broken connection.
// Source: owner.
//
// If the version of the request is not 1, the client gets no reply, whatever the other fields are. Authenticate is not
// called, and onError gets one error about the version.
// Reason: the sender does not speak this protocol, like the sender of a command of another version.
// Source: owner.
func TestPasswordLogin_invalidRequest(t *testing.T) {
	t.Parallel()

	type args struct {
		request []byte
		called  bool // Authenticate decides
	}
	type test struct {
		args   args
		writes [][]byte // after the reply to the greeting
		want   error
	}
	otherVersion := func(version byte, request []byte) []byte { return append([]byte{version}, request[1:]...) }
	refused, silent := [][]byte{{1, 0xff}}, [][]byte{}

	tests := map[string]test{
		"empty username":              {args{credentials("", "pass"), false}, refused, errEmptyUsername},
		"empty password":              {args{credentials("user", ""), false}, refused, errEmptyPassword},
		"empty username and password": {args{credentials("", ""), false}, refused, errEmptyUsername},
		"one character each":          {args{credentials("u", "p"), true}, refused, errDenied},
	}
	for _, version := range []byte{0, 2, 5, 255} {
		for name, request := range map[string][]byte{
			"valid fields":                credentials("user", "pass"),
			"empty username":              credentials("", "pass"),
			"empty password":              credentials("user", ""),
			"empty username and password": credentials("", ""),
		} {
			tests[fmt.Sprintf("version %d, %s", version, name)] = test{
				args{otherVersion(version, request), false}, silent, errInvalidSubnVersion,
			}
		}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				operations := uncalled(t)
				svc := &SOCKS5{
					auth:             byPassword(authenticating(t, tt.args.called, errDenied)),
					connect:          operations.Connect,
					listen:           operations.Listen,
					resolve:          operations.Resolve,
					handshakeTimeout: DefaultHandshakeTimeout,
				}

				recording, conn := record(wrap)
				s := startMemorySession(t, svc.Handle, recording)
				s.run(passwordLogin.exchanges[:1])
				s.send(tt.args.request...)
				expectAfter(t, 0, func() {
					expectStream(t, s.client, slices.Concat(tt.writes...))
					s.expectOneError(tt.want)
				})
				require.Equal(t, tt.writes, (*conn).writes[1:], "calls of Write after the reply to the greeting")
			})
		})
	}
}

// refusedLogins are the logins of RFC 1929 that get a reply with the failure.
var refusedLogins = map[string]struct {
	request []byte
	called  bool // Authenticate is called and returns errDenied
	reason  error
}{
	"empty username": {credentials("", "pass"), false, errEmptyUsername},
	"empty password": {credentials("user", ""), false, errEmptyPassword},
	"Authenticate":   {credentials("user", "wrong"), true, errDenied},
}

// If a login of RFC 1929 is refused and Write of the refusal fails, onError is called once, and the error matches
// the reason of the refusal: the one of Authenticate, or the empty field.
// Reason: the owner of the server needs to know why the client was refused, the lost message matters only to the client.
// The same holds for GSSAPI, see TestGSSNegotiation_refusalIsWrittenOnce.
// Source: chosen by the agents. That a login always gives one error comes from the owner.
//
// The client is a mock that never waits.
func TestPasswordLogin_failedWriteKeepsReason(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		conn *MockConn
		auth *MockAuthFunctions
	}
	setupMocks := func(t *testing.T, request []byte, called bool) mockSet {
		ms := mockSet{NewMockConn(gomock.NewController(t)), authenticating(t, called, errDenied)}
		expectData(ms.conn, slices.Concat(passwordLogin.exchanges[0].request, request))
		gomock.InOrder(
			ms.conn.EXPECT().Write([]byte{5, 2}).Return(2, nil),
			ms.conn.EXPECT().Write([]byte{1, 0xff}).Return(0, errUnitWrite),
		)
		ms.conn.EXPECT().Close()
		return ms
	}

	for name, tt := range refusedLogins {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := setupMocks(t, tt.request, tt.called)
			svc := &SOCKS5{auth: byPassword(ms.auth)}

			var errs []error
			svc.Handle(ms.conn, func(err error) { errs = append(errs, err) })
			require.Len(t, errs, 1, "calls of onError")
			require.ErrorIs(t, errs[0], tt.reason)
		})
	}
}

// If the client does not take the refusal of a login of RFC 1929, and HandshakeTimeout or the context ends the session,
// onError is called once, with the error of this end.
// Reason: a login always gives one error, and an expired limit or a stop is reported in the same way in every phase.
// Source: chosen by the agents.
func TestPasswordLogin_endOfSessionReplacesReason(t *testing.T) {
	t.Parallel()

	stops := map[string]struct {
		after time.Duration
		want  error
	}{
		"HandshakeTimeout": {DefaultHandshakeTimeout, os.ErrDeadlineExceeded},
		"end of context":   {time.Second, context.Canceled},
	}

	for name, tt := range refusedLogins {
		for stopName, stop := range stops {
			t.Run(name+", "+stopName, func(t *testing.T) {
				t.Parallel()
				forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
					svc := &SOCKS5{
						auth:             byPassword(authenticating(t, tt.called, errDenied)),
						handshakeTimeout: DefaultHandshakeTimeout,
					}
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()

					s := startMemorySession(t, with(ctx, svc), wrap)
					s.run(passwordLogin.exchanges[:1])
					s.send(tt.request...)
					if errors.Is(stop.want, context.Canceled) {
						time.AfterFunc(stop.after, cancel)
					}
					expectAfter(t, stop.after, func() { s.expectOneError(stop.want) })
					expectDisconnected(t, "client", s.client.(*memoryConn))
				})
			})
		}
	}
}

// If Options.Listen returns an error, the only reply to BIND has the same status as for an error of Options.Connect:
//   - ErrNotAllowed: X'02',
//   - ErrNetworkUnreachable: X'03',
//   - ErrHostUnreachable: X'04',
//   - ErrConnectionRefused: X'05',
//   - ErrTTLExpired: X'06',
//   - every other error: X'01', also an error of the system and a timeout of any kind.
//
// This also holds for an error that wraps one of them. onError is called once, and its error matches the returned one.
// Reason: one table for both functions of the user.
// Source: owner.
func TestListen_errorChoosesStatus(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		operations *MockOperations
	}
	setupMocks := func(t *testing.T, failure error) mockSet {
		ms := mockSet{NewMockOperations(gomock.NewController(t))}
		ms.operations.EXPECT().Listen().Return(nil, failure)
		return ms
	}

	tests := map[string]struct {
		err    error
		status commandStatus
	}{
		"ErrNotAllowed":                {ErrNotAllowed, 2},
		"ErrNetworkUnreachable":        {ErrNetworkUnreachable, 3},
		"ErrHostUnreachable":           {ErrHostUnreachable, 4},
		"ErrConnectionRefused":         {ErrConnectionRefused, 5},
		"ErrTTLExpired":                {ErrTTLExpired, 6},
		"own error":                    {errors.New("refused by the test"), 1},
		"ECONNREFUSED":                 {syscall.ECONNREFUSED, 1},
		"net.ErrClosed":                {net.ErrClosed, 1},
		"io.EOF":                       {io.EOF, 1},
		"os.ErrDeadlineExceeded":       {os.ErrDeadlineExceeded, 1},
		"context.DeadlineExceeded":     {context.DeadlineExceeded, 1},
		"timeout of an own error type": {onlyTimeout{}, 1},
	}
	wraps := map[string]func(error) error{
		"plain":         func(err error) error { return err },
		"wrapped":       func(err error) error { return fmt.Errorf("no port for you: %w", err) },
		"wrapped twice": func(err error) error { return fmt.Errorf("listen: %w", errors.Join(errors.New("first"), err)) },
	}

	for name, tt := range tests {
		for wrapName, wrap := range wraps {
			t.Run(name+", "+wrapName, func(t *testing.T) {
				t.Parallel()
				failure, to := wrap(tt.err), destination(address4, 21)
				afterEachLogin(t, append([]byte{5, 2, 0}, to...), func(t *testing.T) *SOCKS5 {
					ms := setupMocks(t, failure)
					return &SOCKS5{connect: ms.operations.Connect, listen: ms.operations.Listen, resolve: ms.operations.Resolve}
				}, func(t *testing.T, got refusal) {
					require.Equal(t, append([]byte{5, byte(tt.status), 0}, to...), got.reply)
					require.Len(t, got.errs, 1, "calls of onError")
					require.ErrorIs(t, got.errs[0], failure)
				})
			})
		}
	}
}

// refusedCommand is a command that gets a refusal reply.
type refusedCommand struct {
	command  []byte
	noListen bool
	// setupMocks also returns what brings the session from the command to the refusal reply.
	setupMocks func(t *testing.T) (*MockOperations, func(s *session))
	status     commandStatus
	reason     error
}

func (r refusedCommand) reply() []byte { return failed(r.command, r.status) }

func refusedCommands() map[string]refusedCommand {
	atOnce := func(t *testing.T) (*MockOperations, func(*session)) { return uncalled(t), func(*session) {} }
	toBind := commandTo(bind, localPeer)

	return map[string]refusedCommand{
		"UDP ASSOCIATE":       {commandTo(udpAssoc, localPeer), false, atOnce, notSupported, errUnsupportedCommand},
		"unknown command":     {commandTo(9, localPeer), false, atOnce, notSupported, errUnsupportedCommand},
		"BIND without Listen": {toBind, true, atOnce, notAllowed, ErrNotAllowed},
		"CONNECT fails after 20 s": {
			commandTo(connect, localPeer), false, func(t *testing.T) (*MockOperations, func(*session)) {
				const delay = 20 * time.Second // it does not count for the limit of the reply
				operations := NewMockOperations(gomock.NewController(t))
				operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					DoAndReturn(func(context.Context, int, []byte, int) (net.Conn, error) {
						time.Sleep(delay)
						return nil, ErrConnectionRefused
					})
				return operations, func(*session) { time.Sleep(delay) }
			}, connectionRefused, ErrConnectionRefused,
		},
		"Listen fails": {toBind, false, func(t *testing.T) (*MockOperations, func(*session)) {
			operations := NewMockOperations(gomock.NewController(t))
			operations.EXPECT().Listen().Return(nil, ErrNotAllowed)
			return operations, func(*session) {}
		}, notAllowed, ErrNotAllowed},
		"BindTimeout expires": {toBind, false, func(t *testing.T) (*MockOperations, func(*session)) {
			operations, _ := listening(t)
			return operations, func(s *session) {
				s.expectReply(succeeded)
				time.Sleep(DefaultBindTimeout)
			}
		}, ttlExpired, os.ErrDeadlineExceeded},
		"Accept fails": {toBind, false, func(t *testing.T) (*MockOperations, func(*session)) {
			operations, listener := NewMockOperations(gomock.NewController(t)), newPeerListener()
			t.Cleanup(func() { _ = listener.Close() })
			operations.EXPECT().Listen().Return(failingListener{listener, errDenied}, nil)
			return operations, func(s *session) {
				s.expectReply(succeeded)
				_ = listener.Close()
			}
		}, sockFailure, errDenied},
	}
}

// start brings a session to the moment when its refusal reply begins, which the client does not take yet.
func (r refusedCommand) start(t *testing.T, handshakeTimeout time.Duration, wrap func(net.Conn) io.ReadWriteCloser,
) *session {
	t.Helper()
	operations, untilReply := r.setupMocks(t)
	svc := &SOCKS5{
		auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
		connect:          operations.Connect,
		listen:           operations.Listen,
		resolve:          operations.Resolve,
		handshakeTimeout: handshakeTimeout,
		bindTimeout:      DefaultBindTimeout,
	}
	if r.noListen {
		svc.listen = nil
	}
	s := startMemorySession(t, svc.Handle, wrap)
	s.greet()
	s.send(r.command...)
	untilReply(s)
	return s
}

// Sending a refusal reply takes at most 10 seconds from its start, whatever the reason of the refusal is and however much
// the client has taken by then. After this time the client connection is closed, and Handle returns. onError is called
// twice: first with the reason of the refusal, then with an error that matches os.ErrDeadlineExceeded. A client that
// takes the last byte before gets the whole reply, and onError gets only the reason.
// Reason: RFC 1928 (section 6) demands closing at most 10 seconds after the failure. Programs may count on the number and
// the order of the errors.
// Source: owner.
//
// HandshakeTimeout is the limit instead if it is shorter. A longer one changes nothing, and neither does one that is turned
// off (0 in the handler or negative).
// Reason: the 10 seconds are a rule of the protocol and not an option.
// Source: owner.
func TestRefusalReply_takes10SecondsAtMost(t *testing.T) {
	t.Parallel()

	limits := map[string]struct{ handshakeTimeout, want time.Duration }{
		"HandshakeTimeout of 30 s":       {30 * time.Second, limitOfRefusal},
		"HandshakeTimeout of 10 s":       {10 * time.Second, limitOfRefusal},
		"HandshakeTimeout of 10 s + 1ns": {10*time.Second + 1, limitOfRefusal},
		"HandshakeTimeout of 10 s - 1ns": {10*time.Second - 1, 10*time.Second - 1},
		"HandshakeTimeout of 3 s":        {3 * time.Second, 3 * time.Second},
		"HandshakeTimeout is 0":          {0, limitOfRefusal},
		"HandshakeTimeout is negative":   {-1, limitOfRefusal},
	}
	expires := func(t *testing.T, s *session, r refusedCommand, rest time.Duration) {
		expectAfter(t, rest, func() {
			errs := s.expectReturn()
			require.Len(t, errs, 2, "calls of onError")
			require.ErrorIs(t, errs[0], r.reason)
			require.ErrorIs(t, errs[1], os.ErrDeadlineExceeded)
			expectDisconnected(t, "client", s.client.(*memoryConn))
		})
	}
	clients := map[string]func(t *testing.T, s *session, r refusedCommand, limit time.Duration){
		"client takes nothing": expires,
		"client takes a part, byte by byte": func(t *testing.T, s *session, r refusedCommand, limit time.Duration) {
			for range 3 {
				time.Sleep(limit / 4)
				s.receive(1)
			}
			expires(t, s, r, limit-3*(limit/4))
		},
		"client takes the last byte in time": func(t *testing.T, s *session, r refusedCommand, limit time.Duration) {
			reply := r.reply()
			got := s.receive(len(reply) - 1)
			time.Sleep(limit - time.Nanosecond)
			got = append(got, s.receive(1)...)
			require.Equal(t, reply, got)
			expectAfter(t, 0, func() {
				expectStream(t, s.client, nil)
				s.expectOneError(r.reason)
			})
		},
	}

	for name, r := range refusedCommands() {
		for limitName, limit := range limits {
			for clientName, client := range clients {
				t.Run(name+", "+limitName+", "+clientName, func(t *testing.T) {
					t.Parallel()
					forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
						client(t, r.start(t, limit.handshakeTimeout, wrap), r, limit.want)
					})
				})
			}
		}
	}
}

// The 10 seconds also include Encode of GSSAPI: if it hangs for a refusal reply, Handle returns after 10 seconds, also
// if HandshakeTimeout is turned off. The client has got nothing, and its connection is closed. onError gets the reason
// of the refusal and then an error that matches os.ErrDeadlineExceeded. If Encode returns later, onError is not called
// again, and no goroutine of the session stays.
// Reason: otherwise one wait without a limit would remain.
// Source: owner.
func TestRefusalReply_limitIncludesEncode(t *testing.T) {
	t.Parallel()

	for name, handshakeTimeout := range map[string]time.Duration{"HandshakeTimeout": 30 * time.Second, "no HandshakeTimeout": 0} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctrl, finished := gomock.NewController(t), make(chan struct{})
				finish := sync.OnceFunc(func() { close(finished) })
				t.Cleanup(finish)
				operations, gssapi := NewMockOperations(ctrl), NewMockGSSAPI(ctrl)
				operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					Return(nil, ErrConnectionRefused)
				gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptContext)
				gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptProtectionLevel)
				gssapi.EXPECT().Decode(gomock.Any()).MinTimes(1).DoAndReturn(maskGSSAPI{}.Decode)
				gomock.InOrder(
					gssapi.EXPECT().Encode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Encode), // of the protection level
					gssapi.EXPECT().Encode(gomock.Any()).DoAndReturn(func(data []byte) ([]byte, error) {
						<-finished
						return mask(data), nil
					}),
				)
				svc := &SOCKS5{auth: byGSSAPI(gssapi), connect: operations.Connect, handshakeTimeout: handshakeTimeout}

				s := startGSSSession(t, svc.Handle)
				s.send(commandTo(connect, localPeer)...)
				expectAfter(t, limitOfRefusal, func() { s.expectReturn() })
				expectDisconnected(t, "client", s.raw)

				finish()
				time.Sleep(time.Hour)
				synctest.Wait()
				errs := s.expectReturn()
				require.Len(t, errs, 2, "calls of onError")
				require.ErrorIs(t, errs[0], ErrConnectionRefused)
				require.ErrorIs(t, errs[1], os.ErrDeadlineExceeded)
			})
		})
	}
}

// The limit of 10 seconds is only for refusal replies. For every message of the negotiation and the authentication, also
// X'05' X'FF' and X'01' X'FF', and for every reply that reports success HandshakeTimeout is the only limit: a client that
// does not take it is disconnected after HandshakeTimeout, and never if HandshakeTimeout is turned off.
// Reason: only a refused command has the limit of RFC 1928.
// Source: owner.
func TestRefusalReply_limitIsNotForOtherMessages(t *testing.T) {
	t.Parallel()

	type args struct {
		before  []exchange
		request []byte
		message []byte // what the client does not take, its beginning if it is a reply to a command
	}
	type test struct {
		args       args
		setupMocks func(t *testing.T) *MockOperations
	}
	reaches := func(command commandType) func(t *testing.T) *MockOperations {
		return func(t *testing.T) *MockOperations {
			operations, _ := reaching(t, command, nil)
			return operations
		}
	}
	// the address of the listener of reaching
	firstReply := []byte{5, 0, 0, 1, 192, 0, 2, 1, 1080 >> 8, 1080 & 0xff}
	toBind, success := commandTo(bind, namedPeer), []byte{5, 0, 0, 1}

	tests := map[string]test{
		"method":               {args{nil, []byte{5, 1, 2}, []byte{5, 2}}, uncalled},
		"no acceptable method": {args{nil, []byte{5, 1, 0x80}, []byte{5, 0xff}}, uncalled},
		"password accepted": {
			args{passwordLogin.exchanges[:1], credentials("user", "pass"), []byte{1, 0}}, uncalled},
		"password denied": {
			args{passwordLogin.exchanges[:1], credentials("user", "wrong"), []byte{1, 0xff}}, uncalled},
		"empty username": {
			args{passwordLogin.exchanges[:1], credentials("", "pass"), []byte{1, 0xff}}, uncalled},
		"GSSAPI token": {
			args{gssLogin.exchanges[:1], gssLogin.exchanges[1].request, gssLogin.exchanges[1].reply}, uncalled},
		"GSSAPI refused": {
			args{gssLogin.exchanges[:1], gssMessage(gssProtection, []byte("token")), gssRefusal}, uncalled},
		"CONNECT succeeds": {
			args{noLogin.exchanges, commandTo(connect, namedPeer), success}, reaches(connect)},
		"first reply of BIND":  {args{noLogin.exchanges, toBind, firstReply}, reaches(bind)},
		"second reply of BIND": {args{noLogin.with(toBind, firstReply), nil, success}, reaches(bind)},
	}

	for name, tt := range tests {
		start := func(t *testing.T, handshakeTimeout time.Duration) *session {
			operations := tt.setupMocks(t)
			svc := &SOCKS5{
				auth:             byAnyLogin(maskGSSAPI{}),
				connect:          operations.Connect,
				listen:           operations.Listen,
				resolve:          operations.Resolve,
				handshakeTimeout: handshakeTimeout,
			}
			s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
			s.run(tt.args.before)
			if tt.args.request != nil {
				s.send(tt.args.request...)
			}
			return s
		}
		t.Run(name+", HandshakeTimeout", func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := start(t, 30*time.Second)
				expectAfter(t, 30*time.Second, func() { s.expectOneError(os.ErrDeadlineExceeded) })
			})
		})
		for offName, off := range map[string]time.Duration{"0": 0, "negative": -1} {
			t.Run(name+", HandshakeTimeout is "+offName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					s := start(t, off)
					time.Sleep(24 * time.Hour)
					require.Equal(t, tt.args.message, s.receive(len(tt.args.message)))
				})
			})
		}
	}
}

// onError is called only after everything that the session holds has been closed: the client connection, the connection to
// the remote server and the listener of BIND. So an onError that takes long or never returns delays neither the reply of
// a refused client nor the end of its stream. Handle returns after onError.
// Reason: a slow log must not hold connections and ports. There is one moment for all reports, whatever the error is.
// Source: owner.
func TestOnError_delaysNothing(t *testing.T) {
	t.Parallel()

	type args struct {
		before []exchange
		last   []byte        // the last message of the client
		after  time.Duration // from then until the session ends
		rest   []byte        // everything that the client gets after the last message
	}
	type mockSet struct {
		operations *MockOperations
		closed     func() bool // whether the proxy has closed what it holds except for the client connection
	}
	type test struct {
		args       args
		setupMocks func(t *testing.T) mockSet
		want       error
	}
	nothing := func(t *testing.T) mockSet { return mockSet{uncalled(t), func() bool { return true }} }
	toConnect, toBind := commandTo(connect, namedPeer), commandTo(bind, namedPeer)
	address := []byte{0, 1, 192, 0, 2, 1, 1080 >> 8, 1080 & 0xff} // of the listener and of the remote connection's own end
	success := append([]byte{5, 0}, address...)
	password := passwordLogin.exchanges[:1]

	tests := map[string]test{
		"no acceptable method": {args{nil, []byte{5, 1, 0x80}, 0, []byte{5, 0xff}}, nothing, errRejectedMethods},
		"password denied": {
			args{password, credentials("user", "wrong"), 0, []byte{1, 0xff}}, nothing, nil},
		"empty username": {
			args{password, credentials("", "pass"), 0, []byte{1, 0xff}}, nothing, errEmptyUsername},
		"GSSAPI refused": {
			args{gssLogin.exchanges[:1], gssMessage(gssProtection, []byte("token")), 0, gssRefusal}, nothing, nil},
		"UDP ASSOCIATE": {
			args{noLogin.exchanges, commandTo(udpAssoc, localPeer), 0, failed(commandTo(udpAssoc, localPeer), notSupported)},
			nothing, errUnsupportedCommand},
		"CONNECT fails": {
			args{noLogin.exchanges, toConnect, 0, failed(toConnect, connectionRefused)}, func(t *testing.T) mockSet {
				ms := mockSet{NewMockOperations(gomock.NewController(t)), func() bool { return true }}
				ms.operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					Return(nil, ErrConnectionRefused)
				return ms
			}, ErrConnectionRefused},
		"Listen fails": {
			args{noLogin.exchanges, toBind, 0, failed(toBind, notAllowed)}, func(t *testing.T) mockSet {
				ms := mockSet{NewMockOperations(gomock.NewController(t)), func() bool { return true }}
				ms.operations.EXPECT().Listen().Return(nil, ErrNotAllowed)
				return ms
			}, ErrNotAllowed},
		"BindTimeout expires": {
			args{noLogin.exchanges, toBind, DefaultBindTimeout, append(slices.Clone(success), failed(toBind, ttlExpired)...)},
			func(t *testing.T) mockSet {
				operations, listener := listening(t)
				return mockSet{operations, func() bool { return isClosed(listener.closed) }}
			}, os.ErrDeadlineExceeded},
		"IdleTimeout expires": {
			args{noLogin.exchanges, toConnect, DefaultIdleTimeout, success}, func(t *testing.T) mockSet {
				operations, remote := reaching(t, connect, nil)
				return mockSet{operations, remote.other.isClosed}
			}, os.ErrDeadlineExceeded},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachMemoryClient(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				ms := tt.setupMocks(t)
				svc := &SOCKS5{
					auth:             byAnyLogin(maskGSSAPI{}),
					connect:          ms.operations.Connect,
					listen:           ms.operations.Listen,
					resolve:          ms.operations.Resolve,
					handshakeTimeout: DefaultHandshakeTimeout,
					bindTimeout:      DefaultBindTimeout,
					idleTimeout:      DefaultIdleTimeout,
				}
				released := make(chan struct{})
				release := sync.OnceFunc(func() { close(released) })
				t.Cleanup(release)
				var closedThen []bool // whether everything was closed at each call of onError
				recording, conn := record(wrap)
				s := startMemorySession(t, func(client io.ReadWriteCloser, onError func(error)) {
					svc.Handle(client, func(err error) {
						closedThen = append(closedThen, (*conn).isClosed() && ms.closed())
						onError(err)
						<-released
					})
				}, recording)
				s.run(tt.args.before)
				s.send(tt.args.last...)

				// The client takes what it gets all the time.
				got := make(chan []byte, 1)
				_ = s.client.SetReadDeadline(time.Time{})
				go func() {
					data, _ := io.ReadAll(s.client)
					got <- data
				}()
				expectAfter(t, tt.args.after, func() {
					select {
					case rest := <-got:
						require.Equal(t, tt.args.rest, rest)
					case <-time.After(patience):
						t.Error("onError delays the end of the client's stream")
					}
				})
				time.Sleep(24 * time.Hour)
				require.False(t, isClosed(s.done), "Handle has returned before onError")

				release()
				expectAfter(t, 0, func() {
					errs := s.expectReturn()
					require.Len(t, errs, 1, "calls of onError")
					if tt.want != nil {
						require.ErrorIs(t, errs[0], tt.want)
					}
				})
				require.Equal(t, []bool{true}, closedThen, "everything was closed when onError was called")
			})
		})
	}
}

// If Write of a refusal panics, the caller of Handle gets the panic with its value, the client connection has been closed
// once before, and onError is not called, also not with the reason of the refusal. This holds for a refused login of RFC
// 1929 and for BIND without Options.Listen as for every other refused command, see
// TestClientConnection_panicAfterRefusalIsNotReported.
// Reason: the caller learns of the end of the session in one way, not in two.
// Source: owner, together with issue #38.
func TestRefusal_panicOfWriteIsNotReported(t *testing.T) {
	t.Parallel()
	const value = "panic of the test"

	type args struct {
		messages [][]byte // of the client
		replies  [][]byte // the last one is the refusal, whose Write panics
		called   bool     // Authenticate is called
	}
	type mockSet struct {
		conn *MockConn
		auth *MockAuthFunctions
	}
	toBind := commandTo(bind, localPeer)
	tests := map[string]struct{ args args }{
		"BIND without Listen": {args{
			[][]byte{{5, 1, 0}, toBind}, [][]byte{{5, 0}, failed(toBind, notAllowed)}, false,
		}},
	}
	for name, l := range refusedLogins {
		tests[name] = struct{ args args }{args{[][]byte{{5, 1, 2}, l.request}, [][]byte{{5, 2}, {1, 0xff}}, l.called}}
	}
	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockConn(gomock.NewController(t)), authenticating(t, args.called, errDenied)}
		expectData(ms.conn, slices.Concat(args.messages...))
		gomock.InOrder(
			ms.conn.EXPECT().Write(args.replies[0]).Return(len(args.replies[0]), nil),
			ms.conn.EXPECT().Write(args.replies[1]).DoAndReturn(func([]byte) (int, error) { panic(value) }),
			ms.conn.EXPECT().Close(),
		)
		return ms
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := setupMocks(t, tt.args)
			svc := &SOCKS5{auth: byPassword(ms.auth)}
			svc.auth[typeNoAuth] = &noAuth{}

			require.PanicsWithValue(t, value, func() {
				svc.Handle(ms.conn, func(err error) { t.Errorf("onError was called with %q", err) })
			})
		})
	}
}

// After a refusal the proxy reads nothing more from the client and closes the connection at once, whether the client has
// sent more, still sends or only keeps its connection open. This holds for a refused login, a refused command and the
// second reply of BIND.
// Reason: reading on could save the reply of a client that has sent data which the proxy has not read. In 500 refusals
// with such data no reply was lost, so this is not worth a delay of every refusal.
// Source: owner.
func TestRefusal_readsNothingMore(t *testing.T) {
	t.Parallel()

	type args struct {
		before  []exchange
		request []byte
		after   time.Duration // from the request to the refusal
		rest    []byte        // everything that the client gets after the request
	}
	type test struct {
		args       args
		setupMocks func(t *testing.T) *MockOperations
	}
	toBind, toUDP := commandTo(bind, namedPeer), commandTo(udpAssoc, localPeer)
	firstReply := []byte{5, 0, 0, 1, 192, 0, 2, 1, 1080 >> 8, 1080 & 0xff}

	tests := map[string]test{
		"no acceptable method": {args{nil, []byte{5, 1, 0x80}, 0, []byte{5, 0xff}}, uncalled},
		"GSSAPI refused": {
			args{gssLogin.exchanges[:1], gssMessage(gssProtection, []byte("token")), 0, gssRefusal}, uncalled},
		"BindTimeout expires": {
			args{noLogin.with(toBind, firstReply), nil, DefaultBindTimeout, failed(toBind, ttlExpired)},
			func(t *testing.T) *MockOperations {
				operations, _ := listening(t)
				return operations
			}},
	}
	for name, l := range refusedLogins {
		tests[name] = test{args{passwordLogin.exchanges[:1], l.request, 0, []byte{1, 0xff}}, uncalled}
	}
	for _, l := range allLogins {
		tests["UDP ASSOCIATE, "+l.name] = test{
			args{l.exchanges, l.pack(toUDP), 0, l.pack(failed(toUDP, notSupported))}, uncalled}
	}

	for name, tt := range tests {
		for moreName, more := range map[string]int{"nothing more": 0, "one byte more": 1, "much more": 1 << 20} {
			t.Run(name+", "+moreName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					operations := tt.setupMocks(t)
					svc := &SOCKS5{
						auth:             byAnyLogin(maskGSSAPI{}),
						connect:          operations.Connect,
						listen:           operations.Listen,
						resolve:          operations.Resolve,
						handshakeTimeout: DefaultHandshakeTimeout,
						bindTimeout:      DefaultBindTimeout,
					}
					recording, conn := record(clientKinds[0].wrap)
					s := startMemorySession(t, svc.Handle, recording)
					s.run(tt.args.before)

					_ = s.client.SetWriteDeadline(time.Time{})
					go func() {
						if _, err := s.client.Write(tt.args.request); err == nil && more > 0 {
							_, _ = s.client.Write(make([]byte, more))
						}
					}()
					expectAfter(t, tt.args.after, func() {
						expectStream(t, s.client, tt.args.rest)
						require.Len(t, s.expectReturn(), 1, "calls of onError")
					})
					require.True(t, (*conn).isClosed(), "the client connection is still open")
					require.False(t, (*conn).readLast, "the proxy has read after the refusal")
				})
			})
		}
	}
}
