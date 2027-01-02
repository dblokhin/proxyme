package proxyme

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	timer    *time.Timer
}

// newLimit starts a limit. Zero or negative duration means no limit.
func newLimit(phase string, duration time.Duration) *limit {
	if duration <= 0 {
		return nil
	}
	return &limit{phase: phase, duration: duration, timer: time.NewTimer(duration)}
}

// extend starts the limit anew.
func (l *limit) extend() {
	l.timer.Reset(l.duration)
}

// await returns the result of op, or panics as op does, or returns an interrupted error as soon as the session is
// stopped or the limit expires. In the last case op is left behind: its outcome is dropped, and a value that can be
// closed is closed.
func await[T any](state *state, limit *limit, op func() (T, error)) (T, error) {
	var (
		none    T
		value   T // belongs to op until done has its outcome
		stopped <-chan struct{}
		expired <-chan time.Time
	)
	if state.ctx != nil {
		if err := state.ctx.Err(); err != nil {
			return none, fmt.Errorf("%w: %w", errStopped, err)
		}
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
		return none, fmt.Errorf("%w: %w", errStopped, state.ctx.Err())
	case <-expired:
		return none, fmt.Errorf("%s: %w", limit.phase, errExpired)
	}
}

// awaitContext is await for an op that the end of its context interrupts. Unlike the context of the session,
// this one has no deadline of its own: it ends only after await has returned, so op never reports the end itself.
func awaitContext[T any](state *state, limit *limit, op func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	return await(state, limit, func() (T, error) { return op(ctx) })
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
