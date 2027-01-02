package proxyme

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestRelay_passesDataAndEndOn(t *testing.T) {
	t.Parallel()

	type args struct {
		data         string
		noCloseWrite bool // the destination cannot end its sending direction
	}
	type mockSet struct {
		dst *MockTCPConn
	}
	errEnd := errors.New("end failed")

	// fails is the check of a relay that ends with the error want.
	fails := func(want error) func(t *testing.T, gotErr error) {
		return func(t *testing.T, gotErr error) { require.ErrorIs(t, gotErr, want) }
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T, args args) mockSet
		check      func(t *testing.T, gotErr error)
	}{
		"end is passed on": {
			args: args{data: "data"},
			setupMocks: func(t *testing.T, args args) mockSet {
				ms := mockSet{NewMockTCPConn(gomock.NewController(t))}
				gomock.InOrder(
					ms.dst.EXPECT().Write([]byte(args.data)).Return(len(args.data), nil),
					ms.dst.EXPECT().CloseWrite().Return(nil),
				)
				return ms
			},
			check: func(t *testing.T, gotErr error) { require.NoError(t, gotErr) },
		},
		"end fails": {
			args: args{data: "data"},
			setupMocks: func(t *testing.T, args args) mockSet {
				ms := mockSet{NewMockTCPConn(gomock.NewController(t))}
				gomock.InOrder(
					ms.dst.EXPECT().Write([]byte(args.data)).Return(len(args.data), nil),
					ms.dst.EXPECT().CloseWrite().Return(errEnd),
				)
				return ms
			},
			check: fails(errEnd),
		},
		"write fails": {
			args: args{data: "data"},
			setupMocks: func(t *testing.T, args args) mockSet {
				ms := mockSet{NewMockTCPConn(gomock.NewController(t))}
				ms.dst.EXPECT().Write([]byte(args.data)).Return(0, errUnitWrite)
				return ms // the end is not passed on
			},
			check: fails(errUnitWrite),
		},
		"no CloseWrite": {
			args: args{data: "data", noCloseWrite: true},
			setupMocks: func(t *testing.T, args args) mockSet {
				ms := mockSet{NewMockTCPConn(gomock.NewController(t))}
				ms.dst.EXPECT().Write([]byte(args.data)).Return(len(args.data), nil)
				return ms
			},
			check: fails(errors.ErrUnsupported),
		},
	}
	limits := map[string]time.Duration{"no limit": 0, "limit": time.Hour}

	for name, tt := range tests {
		for limitName, duration := range limits {
			t.Run(name+", "+limitName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					ms := tt.setupMocks(t, tt.args)
					var dst io.Writer = ms.dst
					if tt.args.noCloseWrite {
						dst = struct{ io.Writer }{ms.dst}
					}

					tt.check(t, relay(dst, strings.NewReader(tt.args.data), newLimit("idle", duration)))
				})
			})
		}
	}
}

func TestGSSConn_CloseWriteEndsConnectionBeneath(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)

	raw := NewMockTCPConn(ctrl)
	raw.EXPECT().CloseWrite().Return(nil)
	require.NoError(t, closeWrite(&gssConn{raw: raw}))

	require.ErrorIs(t, closeWrite(&gssConn{raw: NewMockConn(ctrl)}), errors.ErrUnsupported)
}
