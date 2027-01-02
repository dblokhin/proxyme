package proxyme

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func Test_await_result(t *testing.T) {
	want := errors.New("failure")

	n, err := await(&state{}, nil, func() (int, error) { return 7, want })
	if n != 7 || err != want { //nolint
		t.Fatalf("got %d, %v, want 7, %v", n, err, want)
	}
}

// The package user can recover from a panic of its own callback only in the goroutine of Handle.
func Test_await_passesPanicToCaller(t *testing.T) {
	defer func() {
		if got := recover(); got != "callback" {
			t.Fatalf("recovered %v, want callback", got)
		}
	}()

	_, _ = await(&state{}, nil, func() (int, error) { panic("callback") })
}

func Test_await_endedContextDoesNotStartOperation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := await(&state{ctx: ctx}, nil, func() (int, error) {
		t.Error("operation is started")
		return 0, nil
	})
	if !errors.Is(err, errStopped) || !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func Test_await_closesLateResult(t *testing.T) {
	ours, theirs := net.Pipe()
	defer ours.Close()
	release := make(chan struct{})

	_, err := await(&state{}, newLimit("test", 10*time.Millisecond), func() (net.Conn, error) {
		<-release
		return theirs, nil
	})
	if !errors.Is(err, errExpired) || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("got %v", err)
	}

	close(release)
	_ = ours.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := ours.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("late connection is not closed: %v", err)
	}
}

func Test_limit_extend(t *testing.T) {
	limit := newLimit("test", 200*time.Millisecond)
	start := time.Now()

	_, err := await(&state{}, limit, func() (int, error) {
		for range 8 {
			time.Sleep(50 * time.Millisecond)
			limit.extend()
		}
		select {}
	})
	if !errors.Is(err, errExpired) {
		t.Fatalf("got %v", err)
	}
	if passed := time.Since(start); passed < 600*time.Millisecond {
		t.Fatalf("expired after %v, although it was extended", passed)
	}
}
