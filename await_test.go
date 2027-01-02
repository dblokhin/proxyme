package proxyme

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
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
