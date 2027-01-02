package proxyme

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_failAuth(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		conn *MockConn
	}

	tests := map[string]struct {
		setupMocks func(t *testing.T) mockSet
		check      func(t *testing.T, got transition, gotErr error)
	}{
		"common, with no network error": {
			setupMocks: func(t *testing.T) mockSet {
				ms := mockSet{NewMockConn(gomock.NewController(t))}
				ms.conn.EXPECT().Write([]byte{5, 0xff}).Return(2, nil)
				return ms
			},
			check: func(t *testing.T, got transition, gotErr error) {
				require.ErrorIs(t, gotErr, errRejectedMethods)
				require.Nil(t, got)
			},
		},
		"network error": {
			setupMocks: func(t *testing.T) mockSet {
				ms := mockSet{NewMockConn(gomock.NewController(t))}
				ms.conn.EXPECT().Write(gomock.Any()).Return(0, errUnitWrite)
				return ms
			},
			check: func(t *testing.T, got transition, gotErr error) {
				require.ErrorIs(t, gotErr, errUnitWrite)
				require.Nil(t, got)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)

			got, gotErr := failAuth(&state{conn: ms.conn, methods: []authMethod{typeLogin}})
			tt.check(t, got, gotErr)
		})
	}
}

func Test_initial(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		conn   *MockConn
		noAuth *MockAuthHandler // the only method of the server
	}

	// sends makes the client send the greeting.
	sends := func(greeting ...byte) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			ctrl := gomock.NewController(t)
			ms := mockSet{NewMockConn(ctrl), NewMockAuthHandler(ctrl)}
			expectData(ms.conn, greeting)
			return ms
		}
	}

	tests := map[string]struct {
		setupMocks func(t *testing.T) mockSet
		check      func(t *testing.T, ms mockSet, state *state, got transition, gotErr error)
	}{
		"common auth method (noauth)": {
			setupMocks: sends(5, 1, byte(typeNoAuth)),
			check: func(t *testing.T, ms mockSet, state *state, got transition, gotErr error) {
				require.NoError(t, gotErr)
				require.NotNil(t, got)
				require.Equal(t, []authMethod{typeNoAuth}, state.methods)
				require.Same(t, ms.noAuth, state.method)
			},
		},
		"no common auth method": {
			setupMocks: sends(5, 1, byte(typeLogin)),
			check: func(t *testing.T, _ mockSet, state *state, got transition, gotErr error) {
				require.NoError(t, gotErr)
				require.NotNil(t, got)
				require.Equal(t, []authMethod{typeLogin}, state.methods)
				require.Nil(t, state.method)
			},
		},
		"invalid auth request": {
			setupMocks: sends(5, 0),
			check: func(t *testing.T, _ mockSet, _ *state, got transition, gotErr error) {
				require.ErrorIs(t, gotErr, errEmptyMethods)
				require.Nil(t, got)
			},
		},
		"network error": {
			setupMocks: sends(),
			check: func(t *testing.T, _ mockSet, _ *state, got transition, gotErr error) {
				require.ErrorIs(t, gotErr, io.EOF)
				require.Nil(t, got)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)
			state := &state{
				opts: SOCKS5{auth: map[authMethod]authHandler{typeNoAuth: ms.noAuth}},
				conn: ms.conn,
			}

			got, gotErr := initial(state)
			tt.check(t, ms, state, got, gotErr)
		})
	}
}

func Test_authenticate(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		conn     *MockConn
		method   *MockAuthHandler
		hijacked *MockConn // what the method makes of the connection
	}

	// chooses makes the client get the chosen method in the reply.
	chooses := func(t *testing.T, method authMethod) mockSet {
		ctrl := gomock.NewController(t)
		ms := mockSet{NewMockConn(ctrl), NewMockAuthHandler(ctrl), NewMockConn(ctrl)}
		ms.method.EXPECT().method().Return(method)
		ms.conn.EXPECT().Write([]byte{5, byte(method)}).Return(2, nil)
		return ms
	}

	tests := map[string]struct {
		setupMocks func(t *testing.T) mockSet
		check      func(t *testing.T, ms mockSet, state *state, got transition, gotErr error)
	}{
		"common noauth flow": {
			setupMocks: func(t *testing.T) mockSet {
				ms := chooses(t, typeNoAuth)
				ms.method.EXPECT().auth(ms.conn).Return(ms.conn, nil)
				return ms
			},
			check: func(t *testing.T, ms mockSet, state *state, got transition, gotErr error) {
				require.NoError(t, gotErr)
				require.NotNil(t, got)
				require.Same(t, ms.conn, state.conn)
			},
		},
		"check hijack connection": {
			setupMocks: func(t *testing.T) mockSet {
				ms := chooses(t, typeNoAuth)
				ms.method.EXPECT().auth(ms.conn).Return(ms.hijacked, nil)
				return ms
			},
			check: func(t *testing.T, ms mockSet, state *state, got transition, gotErr error) {
				require.NoError(t, gotErr)
				require.NotNil(t, got)
				require.Same(t, ms.hijacked, state.conn)
			},
		},
		"auth error": {
			setupMocks: func(t *testing.T) mockSet {
				ms := chooses(t, typeGSSAPI)
				ms.method.EXPECT().auth(ms.conn).Return(ms.conn, errors.ErrUnsupported)
				return ms
			},
			check: func(t *testing.T, _ mockSet, _ *state, got transition, gotErr error) {
				require.ErrorIs(t, gotErr, errors.ErrUnsupported)
				require.Nil(t, got)
			},
		},
		"network error": {
			setupMocks: func(t *testing.T) mockSet {
				ctrl := gomock.NewController(t)
				ms := mockSet{conn: NewMockConn(ctrl), method: NewMockAuthHandler(ctrl)}
				ms.method.EXPECT().method().Return(typeNoAuth)
				ms.conn.EXPECT().Write(gomock.Any()).Return(0, errUnitWrite)
				return ms // the authentication does not begin
			},
			check: func(t *testing.T, _ mockSet, _ *state, got transition, gotErr error) {
				require.ErrorIs(t, gotErr, errUnitWrite)
				require.Nil(t, got)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)
			state := &state{conn: ms.conn, method: ms.method}

			got, gotErr := authenticate(state)
			tt.check(t, ms, state, got, gotErr)
		})
	}
}

func Test_getCommand(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		conn *MockConn
	}

	// sends makes the client send the command.
	sends := func(command ...byte) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			ms := mockSet{NewMockConn(gomock.NewController(t))}
			expectData(ms.conn, command)
			return ms
		}
	}

	tests := map[string]struct {
		setupMocks func(t *testing.T) mockSet
		check      func(t *testing.T, state *state, got transition, gotErr error)
	}{
		"common command": {
			setupMocks: sends(5, byte(connect), 0, byte(ipv4), 192, 168, 0, 1, 0, 0x77),
			check: func(t *testing.T, state *state, got transition, gotErr error) {
				require.NoError(t, gotErr)
				require.NotNil(t, got)
				require.Equal(t, connect, state.command.commandType)
			},
		},
		"unsupported command type": {
			setupMocks: sends(5, 0x22, 0, byte(ipv4), 192, 168, 0, 1, 0, 0x77),
			check: func(t *testing.T, state *state, got transition, gotErr error) {
				require.ErrorIs(t, gotErr, errUnsupportedCommand)
				require.NotNil(t, got) // the client gets a reply
				require.Equal(t, notSupported, state.status)
			},
		},
		"unsupported address type": {
			setupMocks: sends(5, byte(connect), 0, 0x22, 192, 168, 0, 1, 0, 0x77),
			check: func(t *testing.T, state *state, got transition, gotErr error) {
				require.ErrorIs(t, gotErr, errInvalidAddrType)
				require.NotNil(t, got) // the client gets a reply
				require.Equal(t, addressNotSupported, state.status)
			},
		},
		"invalid command payload (invalid proto version)": {
			setupMocks: sends(5+100, byte(connect), 0, byte(ipv4), 192, 168, 0, 1, 0, 0x77),
			check: func(t *testing.T, _ *state, got transition, gotErr error) {
				require.ErrorIs(t, gotErr, errInvalidCommandVersion)
				require.Nil(t, got)
			},
		},
		"network error": {
			setupMocks: func(t *testing.T) mockSet {
				ms := mockSet{NewMockConn(gomock.NewController(t))}
				expectReads(ms.conn, step{"", errUnitRead})
				return ms
			},
			check: func(t *testing.T, _ *state, got transition, gotErr error) {
				require.ErrorIs(t, gotErr, errUnitRead)
				require.Nil(t, got)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)
			state := &state{conn: ms.conn}

			got, gotErr := getCommand(state)
			tt.check(t, state, got, gotErr)
		})
	}
}

func Test_failCommand(t *testing.T) {
	t.Parallel()

	type args struct {
		command commandRequest
		status  commandStatus
	}
	type mockSet struct {
		conn *MockConn
	}

	// replies makes the client get exactly this reply.
	replies := func(reply []byte) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			ms := mockSet{NewMockConn(gomock.NewController(t))}
			ms.conn.EXPECT().Write(reply).Return(len(reply), nil)
			return ms
		}
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T) mockSet
		check      func(t *testing.T, gotErr error)
	}{
		"common case": {
			args: args{
				command: commandRequest{5, connect, 0, domainName, []byte("google.com"), 80},
				status:  notAllowed,
			},
			setupMocks: replies(append([]byte{5, 2, 0, 3, 10}, "google.com\x00\x50"...)),
			check:      func(t *testing.T, gotErr error) { require.NoError(t, gotErr) },
		},
		"unknown address type": {
			args:       args{command: commandRequest{5, connect, 0, 18, nil, 0}, status: addressNotSupported},
			setupMocks: replies([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0}),
			check:      func(t *testing.T, gotErr error) { require.NoError(t, gotErr) },
		},
		"network error": {
			args: args{
				command: commandRequest{5, connect, 0, ipv4, []byte{192, 0, 2, 7}, 80},
				status:  notSupported,
			},
			setupMocks: func(t *testing.T) mockSet {
				ms := mockSet{NewMockConn(gomock.NewController(t))}
				ms.conn.EXPECT().Write(gomock.Any()).Return(0, errUnitWrite)
				return ms
			},
			check: func(t *testing.T, gotErr error) { require.ErrorIs(t, gotErr, errUnitWrite) },
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)

			got, gotErr := failCommand(&state{conn: ms.conn, command: tt.args.command, status: tt.args.status})
			require.Nil(t, got) // nothing follows
			tt.check(t, gotErr)
		})
	}
}

func Test_runBind(t *testing.T) {
	t.Parallel()

	type args struct {
		noListen bool
	}
	type mockSet struct {
		operations *MockOperations
	}

	tests := map[string]struct {
		args   args
		want   error
		status commandStatus
	}{
		"no listen":  {args{noListen: true}, ErrNotAllowed, notAllowed},
		"yes listen": {args{}, nil, succeeded},
	}
	// Listen is not called yet.
	setupMocks := func(t *testing.T) mockSet { return mockSet{NewMockOperations(gomock.NewController(t))} }

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := setupMocks(t)
			state := &state{}
			if !tt.args.noListen {
				state.opts.listen = ms.operations.Listen
			}

			got, gotErr := runBind(state)
			require.ErrorIs(t, gotErr, tt.want)
			require.NotNil(t, got)
			require.Equal(t, tt.status, state.status)
		})
	}
}

func Test_statusOf(t *testing.T) {
	t.Parallel()

	type args struct {
		reason error
	}

	tests := map[string]struct {
		args args
		want commandStatus
	}{
		"wrapped error of the table": {args{fmt.Errorf("listen: %w", ErrTTLExpired)}, ttlExpired},
		"limit":                      {args{newLimit("bind", time.Hour).expired()}, ttlExpired},
		"limit during accept":        {args{fmt.Errorf("%w: %w", errAccept, errExpired)}, ttlExpired},
		"accept, error of the table": {args{fmt.Errorf("%w: %w", errAccept, ErrNotAllowed)}, sockFailure},
		"timeout that is no limit":   {args{os.ErrDeadlineExceeded}, sockFailure},
		"command not offered":        {args{fmt.Errorf("%w: 3", errUnsupportedCommand)}, notSupported},
		"empty domain name":          {args{errEmptyName}, hostUnreachable},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tt.want, statusOf(tt.args.reason))
		})
	}
}

func Test_parseAddress(t *testing.T) {
	t.Parallel()

	type args struct {
		addr net.Addr
	}
	type result struct {
		addrType addressType
		ip       net.IP
		port     int
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, got result, gotErr error)
	}{
		"non tcp addr": {
			args: args{&net.UDPAddr{IP: net.IP{192, 168, 1, 1}, Port: 7777}},
			check: func(t *testing.T, got result, gotErr error) {
				require.ErrorIs(t, gotErr, errUnknownAddr)
				require.Equal(t, result{}, got)
			},
		},
		"ipv4": {
			args: args{tcpAddr("192.168.1.1", 7777)},
			check: func(t *testing.T, got result, gotErr error) {
				require.NoError(t, gotErr)
				require.Equal(t, result{ipv4, net.IP{192, 168, 1, 1}, 7777}, got)
			},
		},
		"ipv6": {
			args: args{tcpAddr("2001:db8::1", 80)},
			check: func(t *testing.T, got result, gotErr error) {
				require.NoError(t, gotErr)
				require.Equal(t, result{ipv6, net.ParseIP("2001:db8::1"), 80}, got)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got result
			var gotErr error
			got.addrType, got.ip, got.port, gotErr = parseAddress(tt.args.addr)
			tt.check(t, got, gotErr)
		})
	}
}

// Every case runs in a bubble of synctest, because a successful CONNECT relays both directions at the same time.
func Test_runConnect(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		operations     *MockOperations
		client, remote *MockTCPConn
	}
	command := commandRequest{5, connect, 0, ipv4, []byte{192, 168, 1, 1}, 1234}
	reply := []byte{5, 0, 0, 1, 192, 0, 2, 9, 0x12, 0x34} // names the local address of the remote connection

	// connects makes connect return the result for the address of the command. The address is checked inside the call:
	// with an exact matcher gomock would end the goroutine of connect, and the session would go on without a connection.
	connects := func(t *testing.T, connectErr error) mockSet {
		ctrl := gomock.NewController(t)
		ms := mockSet{NewMockOperations(ctrl), NewMockTCPConn(ctrl), NewMockTCPConn(ctrl)}
		ms.operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
			DoAndReturn(func(_ context.Context, addrType int, addr []byte, port int) (net.Conn, error) {
				assert.Equal(t, int(ipv4), addrType)
				assert.Equal(t, command.addr, addr)
				assert.Equal(t, 1234, port)
				if connectErr != nil {
					return nil, connectErr
				}
				return ms.remote, nil
			})
		if connectErr != nil {
			return ms
		}
		ms.remote.EXPECT().LocalAddr().Return(tcpAddr("192.0.2.9", 0x1234))
		ms.remote.EXPECT().Close().Return(nil)
		return ms
	}
	fails := func(connectErr error) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet { return connects(t, connectErr) }
	}
	// refused is the check of a command that is answered with the status because of the error want.
	refused := func(status commandStatus, want error) func(*testing.T, *state, transition, error) {
		return func(t *testing.T, state *state, got transition, gotErr error) {
			require.ErrorIs(t, gotErr, want)
			require.NotNil(t, got) // the client gets a reply
			require.Equal(t, status, state.status)
		}
	}

	tests := map[string]struct {
		setupMocks func(t *testing.T) mockSet
		check      func(t *testing.T, state *state, got transition, gotErr error)
	}{
		"connect error: not allowed": {
			fails(ErrNotAllowed), refused(notAllowed, ErrNotAllowed),
		},
		"connect error: host unreachable": {
			fails(ErrHostUnreachable), refused(hostUnreachable, ErrHostUnreachable),
		},
		"connect error: connection connectionRefused": {
			fails(ErrConnectionRefused), refused(connectionRefused, ErrConnectionRefused),
		},
		"connect error: network unreachable": {
			fails(ErrNetworkUnreachable), refused(networkUnreachable, ErrNetworkUnreachable),
		},
		"connect error: ttl expired": {
			fails(ErrTTLExpired), refused(ttlExpired, ErrTTLExpired),
		},
		"connect error: sock failure": { // any other error
			fails(io.EOF), refused(sockFailure, io.EOF),
		},
		"reply: network error": {
			setupMocks: func(t *testing.T) mockSet {
				ms := connects(t, nil)
				ms.client.EXPECT().Write(gomock.Any()).Return(0, errUnitWrite)
				return ms
			},
			check: func(t *testing.T, _ *state, got transition, gotErr error) {
				require.ErrorIs(t, gotErr, errUnitWrite)
				require.Nil(t, got)
			},
		},
		"reply success": {
			setupMocks: func(t *testing.T) mockSet {
				ms := connects(t, nil)
				ms.client.EXPECT().Write(reply).Return(len(reply), nil)
				// both sides end without data
				ms.client.EXPECT().Read(gomock.Any()).Return(0, io.EOF)
				ms.remote.EXPECT().CloseWrite().Return(nil)
				ms.remote.EXPECT().Read(gomock.Any()).Return(0, io.EOF)
				ms.client.EXPECT().CloseWrite().Return(nil)
				return ms
			},
			check: func(t *testing.T, _ *state, got transition, gotErr error) {
				require.NoError(t, gotErr)
				require.Nil(t, got)
			},
		},
		"reply success, then the remote server fails": { // the client gets the end, and its time is limited
			setupMocks: func(t *testing.T) mockSet {
				ms := connects(t, nil)
				ms.client.EXPECT().Write(reply).Return(len(reply), nil)
				ms.remote.EXPECT().Read(gomock.Any()).Return(0, errUnitRead)
				ms.client.EXPECT().CloseWrite().Return(nil)
				ms.client.EXPECT().Read(gomock.Any()).DoAndReturn(func([]byte) (int, error) {
					<-t.Context().Done() // until the caller closes the connection
					return 0, net.ErrClosed
				})
				return ms
			},
			check: func(t *testing.T, _ *state, got transition, gotErr error) {
				require.ErrorIs(t, gotErr, errUnitRead)
				require.Nil(t, got)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := tt.setupMocks(t)
				state := &state{
					opts:    SOCKS5{connect: ms.operations.Connect},
					conn:    ms.client,
					command: command,
				}

				got, gotErr := runConnect(state)
				synctest.Wait() // what is left of the session is waiting for the client
				tt.check(t, state, got, gotErr)
			})
		})
	}
}

func Test_buildDialAddress(t *testing.T) {
	t.Parallel()

	type args struct {
		addressType addressType
		addr        []byte
	}

	tests := map[string]struct {
		args args
		want string
	}{
		"ipv4":   {args{ipv4, []byte{192, 168, 1, 1}}, "192.168.1.1:777"},
		"ipv6":   {args{ipv6, net.ParseIP("2001:db8::1")}, "[2001:db8::1]:777"},
		"domain": {args{domainName, []byte("google.com")}, "google.com:777"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tt.want, buildDialAddress(int(tt.args.addressType), tt.args.addr, 777))
		})
	}
}
