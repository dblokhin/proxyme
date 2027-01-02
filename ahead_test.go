package proxyme

import (
	"io"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestReadAhead(t *testing.T) {
	t.Parallel()

	type args struct {
		steps []step // what the Reads of the source return
	}
	type mockSet struct {
		src *MockConn
	}
	type result struct {
		data  string
		err   error // of the stream
		left  error
		calls int // of onLeft
	}

	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockConn(gomock.NewController(t))}
		expectReads(ms.src, args.steps...)
		return ms
	}
	// left is the check of a stream that has ended with end before it has given any data. Its reader gets err.
	left := func(end, err error) func(t *testing.T, got result) {
		return func(t *testing.T, got result) {
			require.Empty(t, got.data)
			require.ErrorIs(t, got.err, err)
			require.ErrorIs(t, got.left, errLeft)
			require.ErrorIs(t, got.left, end)
			require.Equal(t, 1, got.calls)
		}
	}
	// stays is the check of a stream that has given data. Its reader gets err after them.
	stays := func(data string, err error) func(t *testing.T, got result) {
		return func(t *testing.T, got result) {
			require.Equal(t, data, got.data)
			require.ErrorIs(t, got.err, err)
			require.NoError(t, got.left)
			require.Zero(t, got.calls)
		}
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, got result)
	}{
		"end":     {args{[]step{{"", io.EOF}}}, left(io.EOF, nil)},
		"failure": {args{[]step{{"", errUnitRead}}}, left(errUnitRead, errUnitRead)},
		"empty reads, then end": {
			args{[]step{{}, {}, {"", io.EOF}}}, left(io.EOF, nil),
		},
		"empty read, then data": {
			args{[]step{{}, {"a", nil}, {"b", nil}, {"", io.EOF}}}, stays("ab", nil),
		},
		"data with end":     {args{[]step{{"a", io.EOF}}}, stays("a", nil)},
		"data with failure": {args{[]step{{"a", errUnitRead}}}, stays("a", errUnitRead)},
		"data, then failure": {
			args{[]step{{"a", nil}, {"", errUnitRead}}}, stays("a", errUnitRead),
		},
	}
	readers := map[string]func(ahead *aheadReader) io.Reader{
		"Read":    func(ahead *aheadReader) io.Reader { return struct{ io.Reader }{ahead} }, // hides WriteTo
		"WriteTo": func(ahead *aheadReader) io.Reader { return ahead },
	}

	for name, tt := range tests {
		for readerName, reader := range readers {
			t.Run(name+", "+readerName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					ms := setupMocks(t, tt.args)
					var got result
					ahead := readAhead(ms.src, func() { got.calls++ })

					var data strings.Builder
					_, got.err = io.Copy(&data, reader(ahead))
					synctest.Wait() // onLeft runs beside the reader

					got.data, got.left = data.String(), ahead.left()
					tt.check(t, got)
				})
			})
		}
	}
}

// Everybody who asks for the stream gets the panic of the Read ahead, and a panic of onLeft stays in its goroutine.
func TestReadAhead_panic(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		ask func(ahead *aheadReader)
	}{
		"Read":    {func(ahead *aheadReader) { _, _ = ahead.Read(make([]byte, 1)) }},
		"WriteTo": {func(ahead *aheadReader) { _, _ = ahead.WriteTo(io.Discard) }},
		"left":    {func(ahead *aheadReader) { _ = ahead.left() }},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				src := NewMockConn(gomock.NewController(t))
				src.EXPECT().Read(gomock.Any()).DoAndReturn(func([]byte) (int, error) { panic("read") })
				calls := 0

				ahead := readAhead(src, func() {
					calls++
					panic("onLeft")
				})
				synctest.Wait()

				require.PanicsWithValue(t, "read", func() { tt.ask(ahead) })
				require.Equal(t, 1, calls, "calls of onLeft")
			})
		})
	}
}

// If left waited for the source, every goroutine of the bubble would be blocked, and this ends the test.
func TestReadAhead_leftDoesNotWait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ours, theirs := io.Pipe()
		defer theirs.Close()

		ahead := readAhead(ours, func() {})
		synctest.Wait() // now the Read is waiting
		require.NoError(t, ahead.left())
	})
}

// Without a limit io.Copy must get the connections themselves after the data that has been read ahead.
func TestReadAhead_keepsZeroCopy(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		src, dst := NewMockDirectSource(ctrl), NewMockDirectDestination(ctrl)
		gomock.InOrder(
			src.EXPECT().Read(gomock.Any()).
				DoAndReturn(func(p []byte) (int, error) { return copy(p, "ahead"), nil }),
			dst.EXPECT().Write([]byte("ahead")).Return(len("ahead"), nil),
			src.EXPECT().WriteTo(dst).Return(int64(len(", rest")), nil),
		)

		readErr, writeErr := relay(dst, readAhead(src, func() {}), nil)
		require.NoError(t, readErr)
		require.NoError(t, writeErr)
	})
}
