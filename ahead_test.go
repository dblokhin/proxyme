package proxyme

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

var errUnitRead = errors.New("read failed")

// script is a stream whose Reads return the given results one after another.
type script struct {
	t     *testing.T
	steps []step
}

type step struct {
	data string
	err  error
}

func (s *script) Read(p []byte) (int, error) {
	if len(s.steps) == 0 {
		s.t.Error("read after the end")
		return 0, io.ErrClosedPipe
	}
	next := s.steps[0]
	s.steps = s.steps[1:]
	return copy(p, next.data), next.err
}

func TestReadAhead(t *testing.T) {
	tests := []struct {
		name  string
		steps []step
		data  string
		err   error // of the stream, nil for an ordinary end
		left  error
	}{
		{name: "end", steps: []step{{"", io.EOF}}, left: io.EOF},
		{name: "failure", steps: []step{{"", errUnitRead}}, err: errUnitRead, left: errUnitRead},
		{name: "empty reads, then end", steps: []step{{}, {}, {"", io.EOF}}, left: io.EOF},
		{name: "empty read, then data", steps: []step{{}, {"a", nil}, {"b", nil}, {"", io.EOF}}, data: "ab"},
		{name: "data with end", steps: []step{{"a", io.EOF}}, data: "a"},
		{name: "data with failure", steps: []step{{"a", errUnitRead}}, data: "a", err: errUnitRead},
		{name: "data, then failure", steps: []step{{"a", nil}, {"", errUnitRead}}, data: "a", err: errUnitRead},
	}
	for _, tt := range tests {
		for name, hide := range map[string]bool{"Read": true, "WriteTo": false} {
			t.Run(tt.name+", "+name, func(t *testing.T) {
				onLeft := make(chan struct{}, 1)
				ahead := readAhead(&script{t, tt.steps}, func() { onLeft <- struct{}{} })

				var src io.Reader = ahead
				if hide {
					src = struct{ io.Reader }{ahead}
				}
				var got strings.Builder
				_, err := io.Copy(&got, src)
				if got.String() != tt.data || !errors.Is(err, tt.err) {
					t.Errorf("got %q, %v, want %q, %v", got.String(), err, tt.data, tt.err)
				}

				left := ahead.left()
				if tt.left == nil {
					if left != nil || len(onLeft) != 0 {
						t.Errorf("left: %v, %d calls of onLeft, want none", left, len(onLeft))
					}
					return
				}
				if !errors.Is(left, errLeft) || !errors.Is(left, tt.left) {
					t.Errorf("left: %v, want %v", left, tt.left)
				}
				select {
				case <-onLeft:
				case <-time.After(5 * time.Second):
					t.Error("onLeft is not called")
				}
			})
		}
	}
}

func TestReadAhead_leftDoesNotWait(t *testing.T) {
	ours, theirs := io.Pipe()
	defer theirs.Close()

	if err := readAhead(ours, func() {}).left(); err != nil {
		t.Errorf("left: %v, want none", err)
	}
}

// zeroCopy is a source that io.Copy can pass on without reading it.
type zeroCopy struct {
	io.Reader
	used bool
}

func (z *zeroCopy) WriteTo(w io.Writer) (int64, error) {
	z.used = true
	return io.Copy(w, z.Reader)
}

// Without a limit io.Copy must get the connection itself after the data that has been read ahead.
func TestReadAhead_keepsZeroCopy(t *testing.T) {
	src := &zeroCopy{Reader: io.MultiReader(strings.NewReader("ahead"), strings.NewReader(", rest"))}
	dst := &sink{}

	if err := relay(dst, readAhead(src, func() {}), nil); err != nil {
		t.Fatalf("relay: %v", err)
	}
	if got := dst.data.String(); got != "ahead, rest" || !src.used {
		t.Errorf("got %q, connection used directly: %v", got, src.used)
	}
}
