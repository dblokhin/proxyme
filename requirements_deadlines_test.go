package proxyme

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// The tests about the time that the two operations of the library have that heed a context: the dial of the default
// connect, which also resolves the name, and the resolution of the name in a BIND request. The limit is ConnectTimeout
// for the first one and BindTimeout for the second one. It counts from the command of the client.
//
// Three things can end the time of an operation, and each keeps one meaning, whoever notices it first:
//   - The limit: the client gets X'06' (TTL expired), onError gets an error that matches os.ErrDeadlineExceeded.
//   - The end of the context of HandleContext: the client gets no reply, onError gets an error that matches ctx.Err().
//   - The dial or the DNS gives up by itself: this is a failure of the host, and the client gets its status.
//
// Source of all tests here: issue #40, agreed to by the owner.
//
// The sessions run in bubbles of synctest, so each moment is exact. All tests are meant to be run with -race.
// requirements_timeouts_linux_test.go has the tests with real connections.

// timedCommands are the commands whose operations have a context.
var timedCommands = map[string]commandType{"CONNECT": connect, "BIND": bind}

// timedOperation is a session whose dial or DNS is the function run.
type timedOperation struct {
	command commandType
	limit   time.Duration   // the one of the command
	parent  context.Context // of the session
	ends    time.Duration   // when the context of the session has its deadline, 0: it has none
	run     func(ctx context.Context) error
}

// beforeCommand is how long the client waits before it sends its command. No limit of an operation counts this time.
const beforeCommand = 10 * time.Second

// start returns when the client has sent its command. All times of the operation count from then on.
func (o timedOperation) start(t *testing.T) *session {
	t.Helper()
	const otherLimit = 7 * time.Minute // of the other command
	svc := &SOCKS5{
		auth: map[authMethod]authHandler{typeNoAuth: &noAuth{}},
		connect: defaultConnect(func(ctx context.Context, _, _ string) (net.Conn, error) {
			return nil, o.run(ctx)
		}),
		resolve:          func(ctx context.Context, _ string) ([]net.IP, error) { return nil, o.run(ctx) },
		listen:           notListening(t).Listen, // the operation never succeeds
		handshakeTimeout: DefaultHandshakeTimeout,
		connectTimeout:   otherLimit,
		bindTimeout:      otherLimit,
	}
	request := connectToDomain(knownName)
	if o.command == bind {
		request = bindToName(knownName)
		svc.bindTimeout = o.limit
	} else {
		svc.connectTimeout = o.limit
	}
	ctx := o.parent
	if ctx == nil {
		ctx = t.Context()
	}
	if o.ends != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, beforeCommand+o.ends)
		t.Cleanup(cancel)
	}

	s := startMemorySession(t, with(ctx, svc), clientKinds[0].wrap)
	s.greet()
	time.Sleep(beforeCommand)
	s.send(request...)
	return s
}

// sessionResult is how a session ends whose command has failed.
type sessionResult struct {
	status commandStatus // of the only reply, or noReply
	err    error         // what the only error of onError matches
	not    []error       // what it does not match
}

const noReply commandStatus = 0xff

var (
	// limitExpired is the same whoever has noticed the end of the limit, so the error does not name a failure of the host.
	limitExpired     = sessionResult{ttlExpired, os.ErrDeadlineExceeded, []error{ErrTTLExpired, ErrHostUnreachable}}
	sessionDeadline  = sessionResult{status: noReply, err: context.DeadlineExceeded}
	sessionCancelled = sessionResult{status: noReply, err: context.Canceled}
)

func (r sessionResult) matches(status commandStatus, err error) bool {
	return status == r.status && errors.Is(err, r.err) &&
		!slices.ContainsFunc(r.not, func(other error) bool { return errors.Is(err, other) })
}

// expectResult waits for the end of the session and checks that it is, as a whole, one of the allowed ones.
func (s *session) expectResult(allowed ...sessionResult) {
	s.t.Helper()
	_ = s.client.SetReadDeadline(time.Now().Add(patience))
	received, err := io.ReadAll(s.client)
	require.NoError(s.t, err, "the client waits for the end of its connection")
	errs := s.expectReturn()
	require.Len(s.t, errs, 1, "calls of onError")

	status := noReply
	if len(received) > 0 {
		const headOfName = 5 // version, status, reserved byte, type and length of the address
		require.Greater(s.t, len(received), headOfName, "reply %v", received)
		size := net.IPv4len + 6
		if addressType(received[3]) == domainName {
			size = headOfName + int(received[4]) + 2
		}
		require.Len(s.t, received, size, "want exactly one reply, got %v", received)
		status = commandStatus(received[1])
	}
	if !slices.ContainsFunc(allowed, func(r sessionResult) bool { return r.matches(status, errs[0]) }) {
		s.t.Fatalf("the session ended with status %d (%d: no reply) and the error %q, want one of %+v",
			status, noReply, errs[0], allowed)
	}
}

// onlyTimeout is an error that only its method Timeout shows to be a timeout.
type onlyTimeout struct{}

func (onlyTimeout) Error() string   { return "no answer in time" }
func (onlyTimeout) Timeout() bool   { return true }
func (onlyTimeout) Temporary() bool { return true }

func dialFailure(err error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: err} }

var unknownHost = &net.DNSError{Err: "no such host", Name: knownName, IsNotFound: true}

// timeoutErrors are the forms in which an interrupted dial or DNS says that its time is over. The package net uses all
// of them but the last one, and which one comes at a deadline is a matter of chance. Only Timeout() is common to them.
var timeoutErrors = map[string]error{
	"context.DeadlineExceeded":   dialFailure(context.DeadlineExceeded),
	"os.ErrDeadlineExceeded":     dialFailure(os.ErrDeadlineExceeded),
	"timeout of the DNS":         dialFailure(&net.DNSError{Err: "i/o timeout", Name: knownName, IsTimeout: true}),
	"ETIMEDOUT":                  dialFailure(os.NewSyscallError("connect", syscall.ETIMEDOUT)),
	"wrapped, only by Timeout()": fmt.Errorf("dial: %w", onlyTimeout{}),
}

// attempts is how often a test repeats what depends on which of two goroutines is faster.
const attempts = 20

// crowd lets many timers of the fake clock end after the time d. They fire in random order, and a goroutine that
// one of them has woken runs while others still fire. So of two goroutines that wait for the same moment each one is the
// first sometimes, as in real time. Without a crowd it is nearly always the library that notices the end of the limit.
func crowd(d time.Duration) {
	const size = 500
	for range size {
		time.AfterFunc(d, func() {})
	}
}

// noticing are the two ways in which an operation that fails with err notices the moment that is the time d away: by the
// end of its context, or by a clock of its own, as a connection does that got the deadline of the context.
func noticing(d time.Duration, err error) map[string]func(context.Context) error {
	return map[string]func(context.Context) error{
		"by its context": func(ctx context.Context) error {
			select {
			case <-ctx.Done():
				return err
			case <-time.After(d + time.Hour):
				return errors.New("the operation was not interrupted")
			}
		},
		"by its own clock": func(context.Context) error {
			time.Sleep(d)
			return err
		},
	}
}

// The context of the dial of the default connect and of the resolution for BIND has a deadline: the limit of the
// operation, counted from the command, or the deadline of the context of HandleContext if this one is earlier. A limit
// that is turned off sets no deadline.
// Reason: net.Dialer divides the time among the addresses of a name only if it knows how much of it there is. Without
// a deadline a silent first address takes all of it. What has to be divided is the time that is really left.
func TestOperationContext_hasDeadline(t *testing.T) {
	t.Parallel()

	type args struct {
		limit, ends time.Duration
	}
	const limit = time.Minute
	tests := map[string]struct {
		args args
		want time.Duration // after the command, 0: no deadline
	}{
		"session without a deadline":            {args{limit, 0}, limit},
		"session ends later":                    {args{limit, limit + 1}, limit},
		"session ends at the same time":         {args{limit, limit}, limit},
		"session ends earlier":                  {args{limit, limit - 1}, limit - 1},
		"limit off, session without a deadline": {args{-1, 0}, 0},
		"limit off, session with a deadline":    {args{-1, 24 * time.Hour}, 24 * time.Hour},
	}

	for commandName, command := range timedCommands {
		for name, tt := range tests {
			t.Run(commandName+"/"+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					type deadline struct {
						at  time.Time
						set bool
					}
					got := make(chan deadline, 1)
					s := timedOperation{command: command, limit: tt.args.limit, ends: tt.args.ends,
						run: func(ctx context.Context) error {
							at, set := ctx.Deadline()
							got <- deadline{at, set}
							return errors.New("refused by the test")
						}}.start(t)
					now := time.Now()
					s.reply()
					s.expectReturn()

					require.Len(t, got, 1, "calls of the operation")
					d := <-got
					require.Equal(t, tt.want != 0, d.set, "the context has a deadline")
					if d.set {
						require.Equal(t, tt.want, d.at.Sub(now), "time until the deadline")
					}
				})
			})
		}
	}
}

// If the limit expires during the default connect or the resolution for BIND, the client gets X'06' (TTL expired), and
// onError gets an error that matches os.ErrDeadlineExceeded. BIND does not call Listen. The result is the same each time:
// it does not matter whether the library notices the end of the limit first or the operation does and returns a timeout
// error of any kind, also one of the DNS.
// Reason: this is the documented meaning of an expired limit. The dial and the limit end at the same moment, so without
// this rule the client would get another status now and then.
func TestOperationLimit_hasOneMeaning(t *testing.T) {
	t.Parallel()
	const limit = time.Minute

	for commandName, command := range timedCommands {
		for errorName, err := range timeoutErrors {
			for noticed, run := range noticing(limit, err) {
				t.Run(commandName+"/"+errorName+"/"+noticed, func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						for range attempts {
							s := timedOperation{command: command, limit: limit, run: run}.start(t)
							crowd(limit)
							expectAfter(t, limit, func() { s.expectResult(limitExpired) })
						}
					})
				})
			}
		}
	}
}

// The same promise for the real dialer and the resolver of the system, while the name server does not answer. The end of
// the context of HandleContext, here by its deadline, also has its one meaning then: no reply, and an error that matches
// ctx.Err().
//
// The handler comes from New, because New chooses the dialer and the resolver.
func TestOperationLimit_duringSystemResolution(t *testing.T) {
	t.Parallel()

	type args struct {
		limit, ends time.Duration // ends: when the context of the session ends
	}
	const first, second = time.Second, 2 * time.Second // the resolver does not give up by itself before
	tests := map[string]struct {
		args args
		want sessionResult
	}{
		"limit":               {args{first, second}, limitExpired},
		"deadline of session": {args{second, first}, sessionDeadline},
	}

	for commandName, command := range timedCommands {
		for name, tt := range tests {
			t.Run(commandName+"/"+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					endLookups(t)
					for i := range attempts {
						svc, err := New(Options{
							AllowNoAuth:    true,
							Listen:         notListening(t).Listen,
							ConnectTimeout: tt.args.limit,
							BindTimeout:    tt.args.limit,
						})
						require.NoError(t, err)
						ctx, cancel := context.WithTimeout(t.Context(), tt.args.ends)
						defer cancel()

						s := startMemorySession(t, with(ctx, svc), clientKinds[0].wrap)
						s.greet()
						host := fmt.Sprintf("a%d.%s", i, ownName(t, hangingName))
						if command == bind {
							s.send(bindToName(host)...)
						} else {
							s.send(connectToDomain(host)...)
						}
						expectAfter(t, first, func() { s.expectResult(tt.want) })
					}
				})
			})
		}
	}
}

// An error that is no timeout keeps its own status and its own meaning also at the moment when the limit expires, such
// as an unknown name or a refused connection. Only if the library has already reported the limit, the client has X'06'
// and onError an error that matches os.ErrDeadlineExceeded. Then the error is dropped. The two are never mixed.
// Reason: the real reason is known, and the status and the error have to tell the same.
func TestOperationLimit_otherErrorKeepsItsMeaning(t *testing.T) {
	t.Parallel()
	const limit = time.Minute

	refused := dialFailure(os.NewSyscallError("connect", syscall.ECONNREFUSED))
	denied := dialFailure(os.NewSyscallError("connect", syscall.EACCES))
	unreachable := sessionResult{status: hostUnreachable, err: ErrHostUnreachable, not: []error{os.ErrDeadlineExceeded}}
	tests := map[string]struct {
		command commandType
		err     error
		own     sessionResult
	}{
		"CONNECT, unknown name": {connect, dialFailure(unknownHost), unreachable},
		"CONNECT, refused": {connect, refused, sessionResult{
			status: connectionRefused, err: ErrConnectionRefused, not: []error{os.ErrDeadlineExceeded}}},
		"CONNECT, any other error": {connect, denied, sessionResult{
			status: sockFailure, err: syscall.EACCES, not: []error{os.ErrDeadlineExceeded}}},
		"BIND, unknown name": {bind, unknownHost, unreachable},
	}
	moments := map[string]struct {
		after   time.Duration
		ends    time.Duration // when the session ends
		allowed func(own sessionResult) []sessionResult
	}{
		"just before the limit": {limit - 1, limit - 1, func(own sessionResult) []sessionResult { return []sessionResult{own} }},
		"at the limit":          {limit, limit, func(own sessionResult) []sessionResult { return []sessionResult{own, limitExpired} }},
		"after the limit":       {limit + 1, limit, func(sessionResult) []sessionResult { return []sessionResult{limitExpired} }},
	}

	for name, tt := range tests {
		for momentName, moment := range moments {
			t.Run(name+"/"+momentName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					for range attempts {
						s := timedOperation{command: tt.command, limit: limit, run: func(context.Context) error {
							time.Sleep(moment.after)
							return tt.err
						}}.start(t)
						crowd(limit)
						expectAfter(t, moment.ends, func() { s.expectResult(moment.allowed(tt.own)...) })
						time.Sleep(time.Second) // the operation has ended too
					}
				})
			})
		}
	}
}

// A timeout that the dial or the DNS reports before the limit expires is a failure of the host, not the end of the limit:
//   - The DNS fails, also by its own timeout: X'04' (host unreachable), and the error matches ErrHostUnreachable.
//     This holds for CONNECT and BIND.
//   - One address has not answered in its share of the time: X'06' (TTL expired), and the error matches ErrTTLExpired.
//
// Reason: a name without an answer is a name without an address. For the client a silent address is the same as
// ETIMEDOUT of the system: no answer in time. The dialer reports it in several forms, so only Timeout() decides.
func TestOperationLimit_timeoutBeforeIt(t *testing.T) {
	t.Parallel()
	const limit = time.Minute

	moments := map[string]struct{ limit, after time.Duration }{
		"at once":               {limit, 0},
		"just before the limit": {limit, limit - 1},
		"limit off":             {-1, 24 * time.Hour},
	}

	for commandName, command := range timedCommands {
		for errorName, err := range timeoutErrors {
			want := sessionResult{status: ttlExpired, err: ErrTTLExpired}
			if dns := new(net.DNSError); command == bind || errors.As(err, &dns) {
				want = sessionResult{status: hostUnreachable, err: ErrHostUnreachable}
			}
			for momentName, moment := range moments {
				t.Run(commandName+"/"+errorName+"/"+momentName, func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						s := timedOperation{command: command, limit: moment.limit, run: func(context.Context) error {
							time.Sleep(moment.after)
							return err
						}}.start(t)
						expectAfter(t, moment.after, func() { s.expectResult(want) })
					})
				})
			}
		}
	}
}

// If the dial of the default connect returns a connection after the limit has expired or the session has been stopped,
// the connection is closed. The client has the result of the limit or of the stop.
// Reason: nobody else knows this connection, it would stay open forever.
func TestOperationLimit_lateConnectionIsClosed(t *testing.T) {
	t.Parallel()
	const first, second = time.Minute, 2 * time.Minute

	tests := map[string]struct {
		limit, ends time.Duration // ends: when the context of the session ends
		want        sessionResult
	}{
		"after the limit":              {first, second, limitExpired},
		"after the end of the session": {second, first, sessionDeadline},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				server, proxy := newMemoryConn(t, localPeer, tcpAddr("192.0.2.1", 1081))
				svc := &SOCKS5{
					auth: map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect: defaultConnect(func(context.Context, string, string) (net.Conn, error) {
						time.Sleep(first + time.Second)
						return proxy, nil
					}),
					handshakeTimeout: DefaultHandshakeTimeout,
					connectTimeout:   tt.limit,
				}
				ctx, cancel := context.WithTimeout(t.Context(), tt.ends)
				defer cancel()

				s := startMemorySession(t, with(ctx, svc), clientKinds[0].wrap)
				s.greet()
				s.send(connectToDomain(knownName)...)
				expectAfter(t, first, func() { s.expectResult(tt.want) })
				require.False(t, proxy.isClosed(), "the connection is closed before the dial has returned it")
				expectAfter(t, time.Second, func() { expectDisconnected(t, "remote server", server) })
			})
		})
	}
}

// If the context of HandleContext ends by its deadline during the default connect or the resolution for BIND, the client
// gets no reply, and onError gets an error that matches ctx.Err(). This also holds if the operation notices the deadline
// first and returns a timeout error of any kind.
// Reason: the program stops the session, this is neither a failure of the host nor an expired limit.
func TestOperationStop_byDeadlineOfSession(t *testing.T) {
	t.Parallel()
	const ends = time.Minute

	for commandName, command := range timedCommands {
		for limitName, limit := range map[string]time.Duration{"later limit": ends + 1, "limit off": -1} {
			for errorName, err := range timeoutErrors {
				for noticed, run := range noticing(ends, err) {
					t.Run(commandName+"/"+limitName+"/"+errorName+"/"+noticed, func(t *testing.T) {
						t.Parallel()
						synctest.Test(t, func(t *testing.T) {
							for range attempts {
								s := timedOperation{command: command, limit: limit, ends: ends, run: run}.start(t)
								crowd(ends)
								expectAfter(t, ends, func() { s.expectResult(sessionDeadline) })
							}
						})
					})
				}
			}
		}
	}
}

// The same promise if the context of HandleContext is cancelled. The operation is interrupted by its context, and it does
// not matter which error it returns for this. The package net reports an interrupted resolution as an error of the DNS.
func TestOperationStop_byCancellation(t *testing.T) {
	t.Parallel()

	failures := map[string]error{
		"context.Canceled": dialFailure(context.Canceled),
		"error of the DNS": dialFailure(&net.DNSError{Err: "operation was canceled", Name: knownName}),
		"timeout":          dialFailure(os.ErrDeadlineExceeded),
	}

	for commandName, command := range timedCommands {
		for limitName, limit := range map[string]time.Duration{"limit on": time.Hour, "limit off": -1} {
			for errorName, err := range failures {
				t.Run(commandName+"/"+limitName+"/"+errorName, func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						for range attempts {
							ctx, cancel := context.WithCancel(t.Context())
							defer cancel()
							interrupted := make(chan struct{})
							s := timedOperation{command: command, limit: limit, parent: ctx,
								run: func(ctx context.Context) error {
									select {
									case <-ctx.Done():
										close(interrupted)
									case <-time.After(24 * time.Hour):
									}
									return err
								}}.start(t)
							synctest.Wait() // the operation is running
							cancel()
							expectAfter(t, 0, func() { s.expectResult(sessionCancelled) })
							synctest.Wait()
							require.True(t, isClosed(interrupted), "the operation goes on after the end of the session")
						}
					})
				})
			}
		}
	}
}

// If the limit and the context of HandleContext end at the same time, the session ends as after one of the two, but
// as a whole: X'06' and an error that matches os.ErrDeadlineExceeded, or no reply and an error that matches ctx.Err().
// Reason: nobody can tell which was first, but the client and the program have to learn the same.
func TestOperationStop_atTheLimit(t *testing.T) {
	t.Parallel()
	const limit = time.Minute

	for commandName, command := range timedCommands {
		for errorName, err := range timeoutErrors {
			for noticed, run := range noticing(limit, err) {
				t.Run(commandName+"/"+errorName+"/"+noticed, func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						for range attempts {
							s := timedOperation{command: command, limit: limit, ends: limit, run: run}.start(t)
							crowd(limit)
							expectAfter(t, limit, func() { s.expectResult(limitExpired, sessionDeadline) })
						}
					})
				})
			}
		}
	}
}

// The errors of Options.Connect are not translated. An error that matches none of the errors of the package gives X'01'
// (general failure), also a timeout of any kind, and onError gets it as it is. ConnectTimeout does not matter.
// Reason: this function sets its own limits and chooses its errors. It can return ErrTTLExpired if it wants X'06'.
//
// The handler comes from New, because New tells the two kinds of connect apart.
func TestCustomConnect_errorsAreNotTranslated(t *testing.T) {
	t.Parallel()
	const limit = time.Minute

	failures := map[string]error{
		"unknown name": unknownHost,
		"refused":      dialFailure(os.NewSyscallError("connect", syscall.ECONNREFUSED)),
	}
	for name, err := range timeoutErrors {
		failures[name] = err
	}

	for name, failure := range failures {
		for momentName, after := range map[string]time.Duration{
			"before ConnectTimeout": limit - 1, "at ConnectTimeout": limit, "after ConnectTimeout": limit + 1,
		} {
			t.Run(name+"/"+momentName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					svc, err := New(Options{
						AllowNoAuth:    true,
						ConnectTimeout: limit,
						Connect: func(int, []byte, int) (net.Conn, error) {
							time.Sleep(after)
							return nil, failure
						},
					})
					require.NoError(t, err)

					s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
					s.greet()
					s.send(connectToDomain(knownName)...)
					expectAfter(t, after, func() {
						s.expectResult(sessionResult{status: sockFailure, err: failure,
							not: []error{ErrTTLExpired, ErrHostUnreachable, ErrConnectionRefused}})
					})
				})
			})
		}
	}
}
