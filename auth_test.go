package proxyme

import (
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_noAuth_method(t *testing.T) {
	t.Parallel()
	require.Equal(t, authMethod(0), noAuth{}.method()) // rfc1928 noauth method
}

func Test_noAuth_auth(t *testing.T) {
	t.Parallel()
	conn := NewMockConn(gomock.NewController(t)) // neither read nor written

	got, err := noAuth{}.auth(conn)
	require.NoError(t, err)
	require.Same(t, conn, got)
}

func Test_usernameAuth_method(t *testing.T) {
	t.Parallel()
	require.Equal(t, authMethod(2), usernameAuth{}.method()) // rfc1928 username/password method
}

func Test_usernameAuth_auth(t *testing.T) {
	t.Parallel()

	type args struct {
		verdict error // of the authenticator
	}
	type mockSet struct {
		conn *MockConn
	}
	const username, password = "xxx", "yyy"
	request := credentials(username, password)
	errDenied := errors.New("invalid login/pass")

	// answers makes the client send the request and expect the reply.
	answers := func(request, reply []byte) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			ms := mockSet{NewMockConn(gomock.NewController(t))}
			expectData(ms.conn, request)
			ms.conn.EXPECT().Write(reply).Return(len(reply), nil)
			return ms
		}
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T) mockSet
		check      func(t *testing.T, asked int, gotErr error)
	}{
		"common valid": {
			setupMocks: answers(request, []byte{1, 0}),
			check: func(t *testing.T, asked int, gotErr error) {
				require.NoError(t, gotErr)
				require.Equal(t, 1, asked)
			},
		},
		"read: network error": {
			setupMocks: func(t *testing.T) mockSet {
				ms := mockSet{NewMockConn(gomock.NewController(t))}
				expectReads(ms.conn, step{"", io.EOF})
				return ms
			},
			check: func(t *testing.T, asked int, gotErr error) {
				require.ErrorIs(t, gotErr, io.EOF)
				require.Zero(t, asked)
			},
		},
		"write: network error": {
			setupMocks: func(t *testing.T) mockSet {
				ms := mockSet{NewMockConn(gomock.NewController(t))}
				expectData(ms.conn, request)
				ms.conn.EXPECT().Write(gomock.Any()).Return(0, errUnitWrite)
				return ms
			},
			check: func(t *testing.T, asked int, gotErr error) {
				require.ErrorIs(t, gotErr, errUnitWrite)
				require.Equal(t, 1, asked)
			},
		},
		"invalid payload": {
			setupMocks: func(t *testing.T) mockSet {
				ms := mockSet{NewMockConn(gomock.NewController(t))}
				expectData(ms.conn, append([]byte{subnVersion + 3}, request[1:]...))
				return ms // gets no reply
			},
			check: func(t *testing.T, asked int, gotErr error) {
				require.ErrorIs(t, gotErr, errInvalidSubnVersion)
				require.Zero(t, asked)
			},
		},
		"auth failed": {
			args:       args{verdict: errDenied},
			setupMocks: answers(request, []byte{1, 0xff}),
			check: func(t *testing.T, asked int, gotErr error) {
				require.ErrorIs(t, gotErr, errDenied)
				require.Equal(t, 1, asked)
			},
		},
		"auth failed, network error": { // the reason is not lost
			args: args{verdict: errDenied},
			setupMocks: func(t *testing.T) mockSet {
				ms := mockSet{NewMockConn(gomock.NewController(t))}
				expectData(ms.conn, request)
				ms.conn.EXPECT().Write([]byte{1, 0xff}).Return(0, errUnitWrite)
				return ms
			},
			check: func(t *testing.T, asked int, gotErr error) {
				require.ErrorIs(t, gotErr, errDenied)
				require.Equal(t, 1, asked)
			},
		},
		"empty username": {
			setupMocks: answers(credentials("", password), []byte{1, 0xff}),
			check: func(t *testing.T, asked int, gotErr error) {
				require.ErrorIs(t, gotErr, errEmptyUsername)
				require.Zero(t, asked)
			},
		},
		"empty password": {
			setupMocks: answers(credentials(username, ""), []byte{1, 0xff}),
			check: func(t *testing.T, asked int, gotErr error) {
				require.ErrorIs(t, gotErr, errEmptyPassword)
				require.Zero(t, asked)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)
			asked := 0
			svc := usernameAuth{authenticator: func(user, pass []byte) error {
				asked++
				require.Equal(t, username, string(user))
				require.Equal(t, password, string(pass))
				return tt.args.verdict
			}}

			got, gotErr := svc.auth(ms.conn)
			require.Same(t, ms.conn, got)
			tt.check(t, asked, gotErr)
		})
	}
}

func Test_gssapiAuth_method(t *testing.T) {
	t.Parallel()
	require.Equal(t, authMethod(1), gssapiAuth{}.method()) // rfc1928 gssapi method
}

// A round ends with the reply, with a refusal, or without a word if the connection has failed.
func Test_gssRound(t *testing.T) {
	t.Parallel()

	type args struct {
		output []byte // of answer
		err    error  // of answer
	}
	type mockSet struct {
		conn *MockConn
	}
	request := []byte{1, gssProtection, 0, 2, 'i', 'n'}
	refusal := []byte{1, 0xff}
	errAnswer := errors.New("answer failed")

	// takes makes the client send a message and get exactly one, whose Write returns err.
	takes := func(message, want []byte, err error) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			ms := mockSet{NewMockConn(gomock.NewController(t))}
			expectData(ms.conn, message)
			ms.conn.EXPECT().Write(want).Return(len(want), err)
			return ms
		}
	}
	// ends expects the error, and answer to be called so many times.
	ends := func(want error, answered int) func(t *testing.T, answered int, gotErr error) {
		return func(t *testing.T, gotAnswered int, gotErr error) {
			require.ErrorIs(t, gotErr, want)
			require.Equal(t, answered, gotAnswered)
		}
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T) mockSet
		check      func(t *testing.T, answered int, gotErr error)
	}{
		"reply": {
			args:       args{output: []byte("out")},
			setupMocks: takes(request, []byte{1, gssProtection, 0, 3, 'o', 'u', 't'}, nil),
			check:      ends(nil, 1),
		},
		"wrong type is refused": {
			setupMocks: takes([]byte{1, gssAuthentication, 0, 0}, refusal, nil),
			check:      ends(errInvalidMessageType, 0),
		},
		"error is refused, its output is dropped": {
			args:       args{output: []byte("out"), err: errAnswer},
			setupMocks: takes(request, refusal, nil),
			check:      ends(errAnswer, 1),
		},
		"too long output is refused": {
			args:       args{output: make([]byte, maxTokenSize+1)},
			setupMocks: takes(request, refusal, nil),
			check:      ends(errInvalidTokenSize, 1),
		},
		"failed refusal keeps the reason": {
			args:       args{err: errAnswer},
			setupMocks: takes(request, refusal, errUnitWrite),
			check:      ends(errAnswer, 1),
		},
		"failed read: nothing is written": {
			setupMocks: func(t *testing.T) mockSet {
				ms := mockSet{NewMockConn(gomock.NewController(t))}
				expectReads(ms.conn, step{"", errUnitRead})
				return ms
			},
			check: ends(errUnitRead, 0),
		},
		"failed write: no refusal": {
			setupMocks: takes(request, []byte{1, gssProtection, 0, 0}, errUnitWrite),
			check:      ends(errUnitWrite, 1),
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)
			answered := 0

			gotErr := gssRound(ms.conn, gssProtection, func(token []byte) ([]byte, error) {
				answered++
				require.Equal(t, "in", string(token))
				return tt.args.output, tt.args.err
			})
			tt.check(t, answered, gotErr)
		})
	}
}

// The level that AcceptProtectionLevel returns selects the connection for the rest of the session, not the offered one.
func Test_gssapiAuth_auth_connection(t *testing.T) {
	t.Parallel()

	type args struct {
		offered, agreed byte
	}
	type mockSet struct {
		conn   *MockConn
		gssapi *MockGSSAPI
	}
	setup := func(t *testing.T, args args) mockSet {
		ctrl := gomock.NewController(t)
		ms := mockSet{NewMockConn(ctrl), NewMockGSSAPI(ctrl)}
		expectData(ms.conn, append(gssMessage(gssAuthentication, nil), gssMessage(gssProtection, []byte("in"))...))
		gomock.InOrder(
			ms.gssapi.EXPECT().AcceptContext(gomock.Any()).Return(true, nil, nil),
			ms.conn.EXPECT().Write([]byte{1, gssAuthentication, 0, 0}).Return(4, nil),
			ms.gssapi.EXPECT().Decode([]byte("in")).Return([]byte{args.offered}, nil),
			ms.gssapi.EXPECT().AcceptProtectionLevel(args.offered).Return(args.agreed, nil),
			ms.gssapi.EXPECT().Encode([]byte{args.agreed}).Return([]byte("out"), nil),
			ms.conn.EXPECT().Write([]byte{1, gssProtection, 0, 3, 'o', 'u', 't'}).Return(7, nil),
		)
		return ms
	}
	plain := func(t *testing.T, ms mockSet, got io.ReadWriteCloser) {
		require.Same(t, ms.conn, got)
	}
	encapsulated := func(t *testing.T, ms mockSet, got io.ReadWriteCloser) {
		require.IsType(t, &gssConn{}, got)
		require.Same(t, ms.conn, got.(*gssConn).raw)
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T, args args) mockSet
		check      func(t *testing.T, ms mockSet, got io.ReadWriteCloser)
	}{
		"2 offered, 0 agreed":   {args{2, 0}, setup, plain},
		"0 offered, 0 agreed":   {args{0, 0}, setup, plain},
		"0 offered, 1 agreed":   {args{0, 1}, setup, encapsulated},
		"1 offered, 255 agreed": {args{1, 255}, setup, encapsulated},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t, tt.args)
			svc := gssapiAuth{gssapi: func() (GSSAPI, error) { return ms.gssapi, nil }}

			got, gotErr := svc.auth(ms.conn)
			require.NoError(t, gotErr)
			tt.check(t, ms, got)
		})
	}
}
