package proxyme

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// Everything in a session that can block runs through await: it never waits longer than the time limit
// of the phase and the context of the session allow. Whoever holds a connection or a listener closes it
// on the way out, and this unblocks the operation that await has left behind.

var (
	errStopped = errors.New("session is stopped")
	errExpired = fmt.Errorf("time limit is expired: %w", os.ErrDeadlineExceeded)
)

// interrupted tells whether err means that await has given up waiting.
func interrupted(err error) bool {
	return errors.Is(err, errStopped) || errors.Is(err, errExpired)
}

// limit is a time limit of one phase. Nil limit never expires.
type limit struct {
	phase    string
	duration time.Duration
	end      time.Time // when the limit expires if nothing extends it, never later than timer
	timer    *time.Timer
}

// newLimit starts a limit. Zero or negative duration means no limit.
func newLimit(phase string, duration time.Duration) *limit {
	if duration <= 0 {
		return nil
	}
	end := time.Now().Add(duration)
	return &limit{phase: phase, duration: duration, end: end, timer: time.NewTimer(duration)}
}

// expired is the error that reports the end of the limit.
func (l *limit) expired() error {
	return fmt.Errorf("%s: %w", l.phase, errExpired)
}

// extend starts the limit anew.
func (l *limit) extend() {
	l.timer.Reset(l.duration)
}

// await returns the result of op, or panics as op does, or returns an interrupted error as soon as the session is
// stopped or the limit expires. In the last case op is left behind: its outcome is dropped, and a value that can be
// closed is closed. If the limit and the session have both ended, the session is stopped: nobody waits for a reply.
func await[T any](state *state, limit *limit, op func() (T, error)) (T, error) {
	var (
		none    T
		value   T // belongs to op until done has its outcome
		stopped <-chan struct{}
		expired <-chan time.Time
	)
	if err := state.stopped(); err != nil {
		return none, err
	}
	if state.ctx != nil {
		stopped = state.ctx.Done()
	}
	if limit != nil {
		defer limit.timer.Stop()
		expired = limit.timer.C
	}

	done := make(chan outcome)
	left := make(chan struct{})
	defer close(left)

	start(func() (err error) {
		value, err = op()
		return err
	}, func(res outcome) {
		select {
		case done <- res:
		case <-left:
			if c, ok := any(value).(io.Closer); ok && res.err == nil {
				_ = c.Close()
			}
		}
	})

	select {
	case res := <-done:
		err := res.result()
		return value, err
	case <-stopped:
		return none, state.stopped()
	case <-expired:
		return none, cmp.Or(state.stopped(), limit.expired())
	}
}

// awaitContext is await for an op that heeds its context. This context ends when await returns, and its deadline tells
// op how much time there is: it is the earlier one of the limit and the deadline of the session.
//
// So op can notice the end of its time itself, even a moment before await does. Its error then gets the meaning that
// await gives to this end, otherwise chance would decide. After the session any error means that it is stopped.
// After the limit only a timeout means that the limit is expired, any other error is the real reason.
func awaitContext[T any](state *state, limit *limit, op func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if end, ok := state.deadline(); ok {
		var release context.CancelFunc
		ctx, release = context.WithDeadline(ctx, end)
		defer release()
	}
	if limit != nil {
		var release context.CancelFunc
		ctx, release = context.WithDeadline(ctx, limit.end)
		defer release()
	}

	return await(state, limit, func() (T, error) {
		value, err := op(ctx)
		if err != nil {
			if stopped := state.stopped(); stopped != nil {
				return value, stopped
			}
			if limit != nil && passed(limit.end) && isTimeout(err) {
				return value, limit.expired()
			}
		}
		return value, err
	})
}

func passed(t time.Time) bool {
	return !time.Now().Before(t)
}

// isTimeout tells whether err means that an operation has run out of time. Errors of package net that a deadline has
// caused match sometimes only context.DeadlineExceeded and sometimes only os.ErrDeadlineExceeded, but always this.
func isTimeout(err error) bool {
	var failure net.Error
	return errors.As(err, &failure) && failure.Timeout()
}

// activeReader extends the limit whenever bytes are read.
type activeReader struct {
	io.Reader
	limit *limit
}

func (a activeReader) Read(p []byte) (int, error) {
	n, err := a.Reader.Read(p)
	if n > 0 {
		a.limit.extend()
	}
	return n, err
}

// activeWriter extends the limit whenever bytes are written.
type activeWriter struct {
	io.Writer
	limit *limit
}

func (a activeWriter) Write(p []byte) (int, error) {
	n, err := a.Writer.Write(p)
	if n > 0 {
		a.limit.extend()
	}
	return n, err
}
