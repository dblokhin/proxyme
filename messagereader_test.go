package proxyme

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestMessageReader(t *testing.T) {
	t.Parallel()

	type args struct {
		steps []step // what the Reads of the source return
		parts []int  // sizes of the parts that are asked for, only the last one may fail
	}
	type mockSet struct {
		src *MockConn
	}

	setupMocks := func(t *testing.T, args args) mockSet {
		ms := mockSet{NewMockConn(gomock.NewController(t))}
		expectReads(ms.src, args.steps...)
		return ms
	}
	// complete and fails are the checks of a message of which n bytes have been read.
	complete := func(n int64) func(t *testing.T, got int64, gotErr error) {
		return func(t *testing.T, got int64, gotErr error) {
			require.NoError(t, gotErr)
			require.Equal(t, n, got)
		}
	}
	fails := func(n int64, want error) func(t *testing.T, got int64, gotErr error) {
		return func(t *testing.T, got int64, gotErr error) {
			require.ErrorIs(t, gotErr, want)
			require.Equal(t, n, got)
		}
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, got int64, gotErr error)
	}{
		"parts in any pieces": {
			args{[]step{{"a", nil}, {"b", nil}, {"cd", nil}}, []int{2, 2}}, complete(4),
		},
		"last part with end":       {args{[]step{{"ab", nil}, {"c", io.EOF}}, []int{2, 1}}, complete(3)},
		"empty part needs no Read": {args{[]step{{"ab", nil}}, []int{2, 0}}, complete(2)},
		"end before the message":   {args{[]step{{"", io.EOF}}, []int{2}}, fails(0, io.EOF)},
		"end inside a part": {
			args{[]step{{"a", nil}, {"", io.EOF}}, []int{2}}, fails(1, io.ErrUnexpectedEOF),
		},
		"end between parts": {
			args{[]step{{"ab", nil}, {"", io.EOF}}, []int{2, 1}}, fails(2, io.ErrUnexpectedEOF),
		},
		"failure inside the message": {
			args{[]step{{"ab", nil}, {"", errUnitRead}}, []int{2, 1}}, fails(2, errUnitRead),
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := setupMocks(t, tt.args)
			message := messageReader{src: ms.src}

			var gotErr error
			for i, size := range tt.args.parts {
				require.NoError(t, gotErr, "part %d", i-1)
				_, gotErr = message.next(size)
			}
			tt.check(t, message.n, gotErr)
		})
	}
}
