package proxyme

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_getAuthHandlers(t *testing.T) {
	t.Parallel()

	type args struct {
		opts Options
	}
	authenticate := func([]byte, []byte) error { return nil }
	gssapi := func() (GSSAPI, error) { return nil, nil }

	// handles is the check that there are handlers of these methods, each under its own, and no others.
	handles := func(methods ...authMethod) func(*testing.T, map[authMethod]authHandler, error) {
		return func(t *testing.T, got map[authMethod]authHandler, gotErr error) {
			require.NoError(t, gotErr)
			require.Len(t, got, len(methods))
			for _, method := range methods {
				require.Contains(t, got, method)
				require.Equal(t, method, got[method].method())
			}
		}
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, got map[authMethod]authHandler, gotErr error)
	}{
		"no methods": {
			check: func(t *testing.T, got map[authMethod]authHandler, gotErr error) {
				require.ErrorIs(t, gotErr, errNoAuthMethod)
				require.Nil(t, got)
			},
		},
		"noauth handler":   {args{Options{AllowNoAuth: true}}, handles(typeNoAuth)},
		"username handler": {args{Options{Authenticate: authenticate}}, handles(typeLogin)},
		"gssapi handler":   {args{Options{GSSAPI: gssapi}}, handles(typeGSSAPI)},
		"multiple handlers": {
			args{Options{AllowNoAuth: true, Authenticate: authenticate, GSSAPI: gssapi}},
			handles(typeNoAuth, typeLogin, typeGSSAPI),
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, gotErr := getAuthHandlers(tt.args.opts)
			tt.check(t, got, gotErr)
		})
	}
}

// New is the subject here, so the test calls the constructor.
func TestNew(t *testing.T) {
	t.Parallel()

	type args struct {
		noAuth bool
		listen bool
	}
	type mockSet struct {
		operations *MockOperations
	}

	notCalled := func(t *testing.T) mockSet { return mockSet{NewMockOperations(gomock.NewController(t))} }

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T) mockSet
		check      func(t *testing.T, got *SOCKS5, gotErr error)
	}{
		"no auth methods error": {
			setupMocks: notCalled,
			check: func(t *testing.T, got *SOCKS5, gotErr error) {
				require.ErrorIs(t, gotErr, errNoAuthMethod)
				require.Nil(t, got)
			},
		},
		"common case": {
			args:       args{noAuth: true},
			setupMocks: notCalled,
			check: func(t *testing.T, got *SOCKS5, gotErr error) {
				require.NoError(t, gotErr)
				require.Contains(t, got.auth, typeNoAuth)
				require.NotNil(t, got.connect)
				require.Nil(t, got.listen)
			},
		},
		"common case: specify listen": {
			args: args{noAuth: true, listen: true},
			setupMocks: func(t *testing.T) mockSet {
				ms := notCalled(t)
				ms.operations.EXPECT().Listen().Return(nil, ErrNotAllowed) // by the check, not by New
				return ms
			},
			check: func(t *testing.T, got *SOCKS5, gotErr error) {
				require.NoError(t, gotErr)
				require.Contains(t, got.auth, typeNoAuth)
				require.NotNil(t, got.connect)
				require.NotNil(t, got.listen)
				_, err := got.listen()
				require.ErrorIs(t, err, ErrNotAllowed)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)
			opts := Options{AllowNoAuth: tt.args.noAuth}
			if tt.args.listen {
				opts.Listen = ms.operations.Listen
			}

			got, gotErr := New(opts)
			tt.check(t, got, gotErr)
		})
	}
}

func TestSOCKS5_Handle(t *testing.T) {
	t.Parallel()

	type args struct {
		noCallback bool
	}
	type mockSet struct {
		conn *MockConn
	}

	setupMocks := func(t *testing.T) mockSet {
		ms := mockSet{NewMockConn(gomock.NewController(t))}
		expectReads(ms.conn, step{"", io.EOF})
		return ms // the caller closes the connection, not Handle
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, got []error)
	}{
		"check error: callback": {
			check: func(t *testing.T, got []error) {
				require.Len(t, got, 1)
				require.ErrorIs(t, got[0], io.EOF)
			},
		},
		"check error: nil callback": { // must not panic
			args:  args{noCallback: true},
			check: func(t *testing.T, got []error) { require.Empty(t, got) },
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := setupMocks(t)
			var got []error
			onError := func(err error) { got = append(got, err) }
			if tt.args.noCallback {
				onError = nil
			}
			svc := SOCKS5{}

			svc.Handle(ms.conn, onError)
			tt.check(t, got)
		})
	}
}
