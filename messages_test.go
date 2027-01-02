package proxyme

import (
	"bytes"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_authRequest_ReadFrom(t *testing.T) {
	t.Parallel()
	//+----+----------+----------+
	//|VER | NMETHODS | METHODS  |
	//+----+----------+----------+
	//| 1  |    1     | 1 to 255 |
	//+----+----------+----------+
	payload := []byte{5, 3, 1, 2, 3}

	type args struct {
		payload []byte
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, got authRequest, n int64, gotErr error)
	}{
		"common case": {
			args: args{payload},
			check: func(t *testing.T, got authRequest, n int64, gotErr error) {
				require.NoError(t, gotErr)
				require.Equal(t, int64(len(payload)), n)
				require.Equal(t, authRequest{version: 5, methods: []authMethod{1, 2, 3}}, got)
			},
		},
		"EOF": {
			args: args{payload[:3]},
			check: func(t *testing.T, _ authRequest, n int64, gotErr error) {
				require.ErrorIs(t, gotErr, io.ErrUnexpectedEOF)
				require.Equal(t, int64(3), n)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got authRequest
			n, gotErr := got.ReadFrom(bytes.NewReader(tt.args.payload))
			tt.check(t, got, n, gotErr)
		})
	}
}

func Test_commandRequest_ReadFrom(t *testing.T) {
	t.Parallel()
	//+----+-----+-------+------+----------+----------+
	//|VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
	//+----+-----+-------+------+----------+----------+
	//| 1  |  1  | X'00' |  1   | Variable |    2     |
	//+----+-----+-------+------+----------+----------+
	// ipv4       addressType = 1
	// domainName addressType = 3
	// ipv6       addressType = 4
	ip4 := []byte{192, 168, 0, 1}
	ip6 := []byte(net.ParseIP("192.168.0.1")) // IPv4-mapped, in 16 bytes
	domain := []byte("google")
	const port = 0x1277
	payload4 := append(append([]byte{5, 1, 0, 1}, ip4...), 0x12, 0x77)
	payload6 := append(append([]byte{5, 1, 0, 4}, ip6...), 0x12, 0x77)
	payloadDomain := append(append([]byte{5, 1, 0, 3, 6}, domain...), 0x12, 0x77)

	type args struct {
		payload []byte
	}

	// reads is the check that the whole payload is read and gives this request.
	reads := func(payload []byte, want commandRequest) func(*testing.T, commandRequest, int64, error) {
		return func(t *testing.T, got commandRequest, n int64, gotErr error) {
			require.NoError(t, gotErr)
			require.Equal(t, int64(len(payload)), n)
			require.Equal(t, want, got)
		}
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, got commandRequest, n int64, gotErr error)
	}{
		"common case ip4":    {args{payload4}, reads(payload4, commandRequest{5, connect, 0, ipv4, ip4, port})},
		"common case ip6":    {args{payload6}, reads(payload6, commandRequest{5, connect, 0, ipv6, ip6, port})},
		"common case domain": {args{payloadDomain}, reads(payloadDomain, commandRequest{5, connect, 0, domainName, domain, port})},
		"invalid address type": {
			args: args{[]byte{5, 1, 0, 0x10, 192, 168, 0, 1, 0, 0x77}},
			check: func(t *testing.T, got commandRequest, _ int64, gotErr error) {
				require.ErrorIs(t, gotErr, errInvalidAddrType)
				require.Equal(t, addressType(0x10), got.addressType)
			},
		},
		"EOF": {
			args: args{payload4[:3]},
			check: func(t *testing.T, _ commandRequest, n int64, gotErr error) {
				require.ErrorIs(t, gotErr, io.ErrUnexpectedEOF)
				require.Equal(t, int64(3), n)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got commandRequest
			n, gotErr := got.ReadFrom(bytes.NewReader(tt.args.payload))
			tt.check(t, got, n, gotErr)
		})
	}
}

func Test_loginRequest_ReadFrom(t *testing.T) {
	t.Parallel()
	//+----+------+----------+------+----------+
	//|VER | ULEN |  UNAME   | PLEN |  PASSWD  |
	//+----+------+----------+------+----------+
	//| 1  |  1   | 1 to 255 |  1   | 1 to 255 |
	//+----+------+----------+------+----------+
	payload := []byte("\x01\x03xxx\x03yyy")

	type args struct {
		payload []byte
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, got loginRequest, n int64, gotErr error)
	}{
		"common case": {
			args: args{payload},
			check: func(t *testing.T, got loginRequest, n int64, gotErr error) {
				require.NoError(t, gotErr)
				require.Equal(t, int64(len(payload)), n)
				require.Equal(t, loginRequest{1, []byte("xxx"), []byte("yyy")}, got)
			},
		},
		"EOF": {
			args: args{payload[:3]},
			check: func(t *testing.T, _ loginRequest, n int64, gotErr error) {
				require.ErrorIs(t, gotErr, io.ErrUnexpectedEOF)
				require.Equal(t, int64(3), n)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got loginRequest
			n, gotErr := got.ReadFrom(bytes.NewReader(tt.args.payload))
			tt.check(t, got, n, gotErr)
		})
	}
}

func Test_gssapiMessage_ReadFrom(t *testing.T) {
	t.Parallel()
	//+------+------+------+.......................+
	//+ ver  | mtyp | len  |       token           |
	//+------+------+------+.......................+
	//+ 0x01 | 0x01 | 0x02 | up to 2^16 - 1 octets |
	//+------+------+------+.......................+
	token := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 11, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0}
	payload := append([]byte{1, gssAuthentication, 0, 21}, token...)

	type args struct {
		payload []byte
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, got gssapiMessage, n int64, gotErr error)
	}{
		"common case": {
			args: args{payload},
			check: func(t *testing.T, got gssapiMessage, n int64, gotErr error) {
				require.NoError(t, gotErr)
				require.Equal(t, int64(len(payload)), n)
				require.Equal(t, gssapiMessage{1, gssAuthentication, token}, got)
			},
		},
		"EOF": {
			args: args{payload[:3]},
			check: func(t *testing.T, _ gssapiMessage, n int64, gotErr error) {
				require.ErrorIs(t, gotErr, io.ErrUnexpectedEOF)
				require.Equal(t, int64(3), n)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got gssapiMessage
			n, gotErr := got.ReadFrom(bytes.NewReader(tt.args.payload))
			tt.check(t, got, n, gotErr)
		})
	}
}

// accepted and refusedWith are the checks of validate.
func accepted(t *testing.T, gotErr error) {
	t.Helper()
	require.NoError(t, gotErr)
}

func refusedWith(want error) func(t *testing.T, gotErr error) {
	return func(t *testing.T, gotErr error) {
		t.Helper()
		require.ErrorIs(t, gotErr, want)
	}
}

func Test_commandRequest_validate(t *testing.T) {
	t.Parallel()
	ip := []byte{192, 168, 1, 1}

	type args struct {
		request commandRequest
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, gotErr error)
	}{
		"common valid":  {args{commandRequest{5, connect, 0, ipv4, ip, 1080}}, accepted},
		"invalid proto": {args{commandRequest{0, connect, 0, ipv4, ip, 1080}}, refusedWith(errInvalidCommandVersion)},
		"invalid rsv":   {args{commandRequest{5, connect, 1, ipv4, ip, 1080}}, refusedWith(errInvalidRsv)},
		"invalid address type 0": {
			args{commandRequest{5, connect, 0, 0, ip, 1080}}, refusedWith(errInvalidAddrType),
		},
		"invalid address type 2": {
			args{commandRequest{5, connect, 0, 2, ip, 1080}}, refusedWith(errInvalidAddrType),
		},
		"invalid address type 5": {
			args{commandRequest{5, connect, 0, 5, ip, 1080}}, refusedWith(errInvalidAddrType),
		},
		"invalid address ipv6 type + ip v4": {
			args{commandRequest{5, connect, 0, ipv6, ip, 1080}}, refusedWith(errInvalidAddr),
		},
		"invalid address ipv4 type + ip nil": {
			args{commandRequest{5, connect, 0, ipv4, nil, 1080}}, refusedWith(errInvalidAddr),
		},
		"invalid address ipv4 type + [3]ip": {
			args{commandRequest{5, connect, 0, ipv4, []byte{1, 2, 3}, 1080}}, refusedWith(errInvalidAddr),
		},
		"invalid port": {args{commandRequest{5, connect, 0, ipv4, ip, 0}}, refusedWith(errInvalidPort)},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tt.check(t, tt.args.request.validate())
		})
	}
}

func Test_authRequest_validate(t *testing.T) {
	t.Parallel()
	methods := []authMethod{typeNoAuth, typeLogin, typeGSSAPI}

	type args struct {
		request authRequest
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, gotErr error)
	}{
		"common valid":  {args{authRequest{5, methods}}, accepted},
		"invalid proto": {args{authRequest{0, methods}}, refusedWith(errInvalidAuthVersion)},
		"empty methods": {args{authRequest{5, []authMethod{}}}, refusedWith(errEmptyMethods)},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tt.check(t, tt.args.request.validate())
		})
	}
}

func Test_loginRequest_validate(t *testing.T) {
	t.Parallel()
	username, password := []byte("username"), []byte("password")

	type args struct {
		request loginRequest
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, gotErr error)
	}{
		"common valid":     {args{loginRequest{1, username, password}}, accepted},
		"invalid proto":    {args{loginRequest{0, username, password}}, refusedWith(errInvalidSubnVersion)},
		"invalid username": {args{loginRequest{1, nil, password}}, refusedWith(errEmptyUsername)},
		"invalid password": {args{loginRequest{1, username, nil}}, refusedWith(errEmptyPassword)},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tt.check(t, tt.args.request.validate())
		})
	}
}

func Test_gssapiMessage_validate(t *testing.T) {
	t.Parallel()
	token := []byte("some_string_token")

	type args struct {
		message gssapiMessage // is expected to be of the type gssAuthentication
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, gotErr error)
	}{
		"common valid":           {args{gssapiMessage{1, gssAuthentication, token}}, accepted},
		"invalid proto":          {args{gssapiMessage{0, gssAuthentication, token}}, refusedWith(errInvalidSubnVersion)},
		"invalid message type 0": {args{gssapiMessage{1, 0, token}}, refusedWith(errInvalidMessageType)},
		"invalid message type 4": {args{gssapiMessage{1, 4, token}}, refusedWith(errInvalidMessageType)},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tt.check(t, tt.args.message.validate(gssAuthentication))
		})
	}
}

func Test_authReply_WriteTo(t *testing.T) {
	t.Parallel()
	//+----+--------+
	//|VER | METHOD |
	//+----+--------+
	//| 1  |   1    |
	//+----+--------+
	var got bytes.Buffer
	n, err := authReply{method: typeGSSAPI}.WriteTo(&got)
	require.NoError(t, err)
	require.Equal(t, []byte{5, 1}, got.Bytes())
	require.Equal(t, int64(2), n)
}

// writeMocks is the destination of a message.
type writeMocks struct {
	w *MockConn
}

// The three ways in which a message meets its destination.
func takesMessage(message []byte) func(t *testing.T) writeMocks {
	return func(t *testing.T) writeMocks {
		t.Helper()
		ms := writeMocks{NewMockConn(gomock.NewController(t))}
		ms.w.EXPECT().Write(message).Return(len(message), nil)
		return ms
	}
}

func failsToWrite(t *testing.T) writeMocks {
	t.Helper()
	ms := writeMocks{NewMockConn(gomock.NewController(t))}
	ms.w.EXPECT().Write(gomock.Any()).Return(0, errUnitWrite)
	return ms
}

func getsNothing(t *testing.T) writeMocks {
	t.Helper()
	return writeMocks{NewMockConn(gomock.NewController(t))}
}

// written and notWritten are the checks of WriteTo.
func written(size int) func(t *testing.T, n int64, gotErr error) {
	return func(t *testing.T, n int64, gotErr error) {
		t.Helper()
		require.NoError(t, gotErr)
		require.Equal(t, int64(size), n)
	}
}

func notWritten(want error) func(t *testing.T, n int64, gotErr error) {
	return func(t *testing.T, n int64, gotErr error) {
		t.Helper()
		require.ErrorIs(t, gotErr, want)
		require.Zero(t, n)
	}
}

func Test_commandReply_WriteTo(t *testing.T) {
	t.Parallel()
	// +----+-----+-------+------+----------+----------+
	// |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
	// +----+-----+-------+------+----------+----------+
	// | 1  |  1  | X'00' |  1   | Variable |    2     |
	// +----+-----+-------+------+----------+----------+
	ip4 := []byte{192, 168, 0, 1}
	ip6 := []byte(net.ParseIP("192.168.0.1")) // IPv4-mapped, in 16 bytes
	const port = 0x1277
	message4 := append(append([]byte{5, 0, 0, 1}, ip4...), 0x12, 0x77)
	message6 := append(append([]byte{5, 7, 0, 4}, ip6...), 0x12, 0x77)
	messageDomain := []byte("\x05\x01\x00\x03\x06google\x12\x77")

	type args struct {
		reply commandReply
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T) writeMocks
		check      func(t *testing.T, n int64, gotErr error)
	}{
		"common ipv4": {
			args{commandReply{succeeded, 0, ipv4, ip4, port}}, takesMessage(message4), written(len(message4)),
		},
		"common ipv6": {
			args{commandReply{notSupported, 0, ipv6, ip6, port}}, takesMessage(message6), written(len(message6)),
		},
		"common domain": {
			args{commandReply{sockFailure, 0, domainName, []byte("google"), port}},
			takesMessage(messageDomain), written(len(messageDomain)),
		},
		"invalid domain (big size)": {
			args{commandReply{succeeded, 0, domainName, make([]byte, maxDomainSize+1), port}},
			getsNothing, notWritten(errInvalidAddr),
		},
		"network error": {
			args{commandReply{succeeded, 0, domainName, make([]byte, maxDomainSize), port}},
			failsToWrite, notWritten(errUnitWrite),
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)

			n, gotErr := tt.args.reply.WriteTo(ms.w)
			tt.check(t, n, gotErr)
		})
	}
}

func Test_gssapiMessage_WriteTo(t *testing.T) {
	t.Parallel()
	// +------+------+------+.......................+
	// + ver  | mtyp | len  |       token           |
	// +------+------+------+.......................+
	// + 0x01 | 0x01 | 0x02 | up to 2^16 - 1 octets |
	// +------+------+------+.......................+
	token := []byte{1, 2, 3, 4, 5, 6, 7, 9, 10} // for test len within a byte
	message := append([]byte{1, gssAuthentication, 0, 9}, token...)

	type args struct {
		message gssapiMessage
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T) writeMocks
		check      func(t *testing.T, n int64, gotErr error)
	}{
		"common": {
			args{gssapiMessage{1, gssAuthentication, token}}, takesMessage(message), written(len(message)),
		},
		"invalid token size": {
			args{gssapiMessage{1, gssAuthentication, make([]byte, maxTokenSize+1)}},
			getsNothing, notWritten(errInvalidTokenSize),
		},
		"network error": {
			args{gssapiMessage{1, gssAuthentication, token}}, failsToWrite, notWritten(errUnitWrite),
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)

			n, gotErr := tt.args.message.WriteTo(ms.w)
			tt.check(t, n, gotErr)
		})
	}
}
