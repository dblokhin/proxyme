package proxyme

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_await_result(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		want := errors.New("failure")

		n, err := await(&state{}, nil, func() (int, error) { return 7, want })
		require.Equal(t, 7, n)
		require.Same(t, want, err) // not only errors.Is: nothing is added to the error
	})
}

// The package user can recover from a panic of its own callback only in the goroutine of Handle.
func Test_await_passesPanicToCaller(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		require.PanicsWithValue(t, "callback", func() {
			_, _ = await(&state{}, nil, func() (int, error) { panic("callback") })
		})
	})
}

func Test_await_endedContextDoesNotStartOperation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		started := false

		_, err := await(&state{ctx: ctx}, nil, func() (int, error) {
			started = true
			return 0, nil
		})
		synctest.Wait() // an operation that has been started is done by then

		require.ErrorIs(t, err, errStopped)
		require.ErrorIs(t, err, context.Canceled)
		require.False(t, started, "operation is started")
	})
}

func Test_await_closesLateResult(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		late := NewMockTCPConn(gomock.NewController(t))
		released := make(chan struct{})
		release := sync.OnceFunc(func() { close(released) })
		defer release() // also if a check fails: no goroutine may stay behind in the bubble
		start := time.Now()

		_, err := await(&state{}, newLimit("test", time.Hour), func() (net.Conn, error) {
			<-released
			return late, nil
		})
		require.ErrorIs(t, err, errExpired)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, time.Hour, time.Since(start))

		late.EXPECT().Close().Return(nil)
		release()
		synctest.Wait() // the operation has ended, and its result is closed
	})
}

// Nobody could recover from a panic that comes so late, it would end the process. So would it end this test.
func Test_await_dropsLatePanic(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		late func(t *testing.T) (net.Conn, error) // the end of the operation that await has left behind
	}{
		"operation": {func(*testing.T) (net.Conn, error) { panic("late") }},
		"Close of its result": {func(t *testing.T) (net.Conn, error) {
			conn := NewMockTCPConn(gomock.NewController(t))
			conn.EXPECT().Close().DoAndReturn(func() error { panic("late") })
			return conn, nil
		}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				_, err := await(&state{}, newLimit("test", time.Hour), func() (net.Conn, error) {
					time.Sleep(2 * time.Hour) // passes time on the fake clock
					return tt.late(t)
				})
				require.ErrorIs(t, err, errExpired)
				time.Sleep(2 * time.Hour)
				synctest.Wait()
			})
		})
	}
}

func Test_limit_extend(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const (
			duration = time.Hour
			pause    = 50 * time.Minute
			times    = 8
		)
		release := make(chan struct{})
		defer close(release)
		limit := newLimit("test", duration)
		start := time.Now()

		_, err := await(&state{}, limit, func() (int, error) {
			for range times {
				time.Sleep(pause) // passes time on the fake clock
				limit.extend()
			}
			<-release
			return 0, nil
		})
		require.ErrorIs(t, err, errExpired)
		require.Equal(t, times*pause+duration, time.Since(start))
	})
}

// An operation that heeds its context can notice the end of its time before await does. The meaning of this end must not
// depend on who is first. Each case runs often, because await chooses by chance between things that are ready.
func Test_awaitContext_endOfTime(t *testing.T) {
	t.Parallel()

	const (
		sooner = time.Second
		later  = time.Minute
	)
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	timeout := &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}

	type args struct {
		limit   time.Duration // 0: none
		session time.Duration // deadline of the context of the session, 0: none
		after   time.Duration // when the operation fails
		failure error
	}
	tests := map[string]struct {
		args args
		want []error // the error matches all of them
	}{
		"timeout before the limit":                {args{later, 0, sooner, timeout}, []error{timeout}},
		"timeout at the limit":                    {args{sooner, 0, sooner, timeout}, []error{errExpired}},
		"dns timeout at the limit":                {args{sooner, 0, sooner, &net.DNSError{IsTimeout: true}}, []error{errExpired}},
		"timeout at the limit before the session": {args{sooner, later, sooner, timeout}, []error{errExpired}},
		"timeout at the end of the session": {
			args{later, sooner, sooner, timeout}, []error{errStopped, context.DeadlineExceeded},
		},
		"other error at the end of the session": {
			args{later, sooner, sooner, refused}, []error{errStopped, context.DeadlineExceeded},
		},
		"timeout at the end of the session without a limit": {
			args{0, sooner, sooner, timeout}, []error{errStopped, context.DeadlineExceeded},
		},
		"timeout without any end": {args{0, 0, later, timeout}, []error{timeout}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				for range 50 {
					session := t.Context()
					if tt.args.session > 0 {
						var cancel context.CancelFunc
						session, cancel = context.WithTimeout(session, tt.args.session)
						defer cancel()
					}

					_, err := awaitContext(&state{ctx: session}, newLimit("test", tt.args.limit),
						func(context.Context) (int, error) {
							time.Sleep(tt.args.after) // the work of the operation, on the fake clock
							return 0, tt.args.failure
						})

					for _, want := range tt.want {
						require.ErrorIs(t, err, want)
					}
				}
			})
		})
	}
}

// The operation has noticed the end of the limit, but the timer that await looks at has not fired yet: a timeout means
// the limit, any other error is the real reason.
func Test_awaitContext_operationNoticesLimitFirst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for failure, want := range map[error]error{
			os.ErrDeadlineExceeded: errExpired,
			syscall.ECONNREFUSED:   syscall.ECONNREFUSED,
		} {
			lagging := &limit{phase: "test", end: time.Now(), timer: time.NewTimer(time.Hour)} // the fake clock

			_, err := awaitContext(&state{}, lagging, func(context.Context) (int, error) { return 0, failure })

			require.ErrorIs(t, err, want)
		}
	})
}

// The end of the session goes before the limit in every phase, so the session does not try to send a reply after it.
func Test_await_limitAndSessionEndTogether(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for range 50 { // await chooses by chance between things that are ready
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()

			_, err := await(&state{ctx: ctx}, newLimit("test", time.Second), func() (int, error) {
				time.Sleep(time.Minute) // passes time on the fake clock
				return 0, nil
			})

			require.ErrorIs(t, err, errStopped)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			time.Sleep(time.Minute) // the operation has ended too
		}
	})
}
