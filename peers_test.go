package proxyme

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_peers_include(t *testing.T) {
	t.Parallel()

	type args struct {
		addr net.Addr
	}
	v4, v6 := net.IP{10, 1, 2, 3}, net.ParseIP("2001:db8::1")

	tests := map[string]struct {
		peers peers
		args  args
		want  bool
	}{
		"same ipv4, peer in 16 bytes":    {peers{v4}, args{tcpAddr("10.1.2.3", 20)}, true},
		"same ipv4, request in 16 bytes": {peers{v4.To16()}, args{&net.TCPAddr{IP: v4}}, true},
		"other ipv4":                     {peers{v4}, args{tcpAddr("10.9.9.9", 20)}, false},
		"same ipv6":                      {peers{v6}, args{tcpAddr("2001:db8::1", 20)}, true},
		"other ipv6":                     {peers{v6}, args{tcpAddr("2001:db8::2", 20)}, false},
		"second of several":              {peers{v6, v4}, args{tcpAddr("10.1.2.3", 20)}, true},
		"any, 0.0.0.0":                   {peers{net.IPv4zero.To4()}, args{tcpAddr("2001:db8::1", 20)}, true},
		"any, ::":                        {peers{net.IPv6unspecified}, args{tcpAddr("10.1.2.3", 20)}, true},
		"any, mapped 0.0.0.0":            {peers{net.IPv4zero.To16()}, args{tcpAddr("10.1.2.3", 20)}, true},
		"not a tcp address":              {peers{v4}, args{&net.UDPAddr{IP: v4}}, false},
		"no address at all":              {peers{v4}, args{nil}, false},
		"any, not a tcp address":         {peers{net.IPv4zero}, args{&net.UnixAddr{}}, true},
		"nobody":                         {nil, args{tcpAddr("10.1.2.3", 20)}, false},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tt.want, tt.peers.include(tt.args.addr))
		})
	}
}

func Test_peers_admit(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		conn *MockTCPConn
	}
	// comes is a connection whose address is given by remoteAddr and that is closed so many times.
	comes := func(closes int, remoteAddr func() net.Addr) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			ms := mockSet{NewMockTCPConn(gomock.NewController(t))}
			ms.conn.EXPECT().RemoteAddr().DoAndReturn(remoteAddr)
			ms.conn.EXPECT().Close().Return(nil).Times(closes)
			return ms
		}
	}
	admits := func(want bool) func(t *testing.T, admit func() bool) {
		return func(t *testing.T, admit func() bool) { require.Equal(t, want, admit()) }
	}

	tests := map[string]struct {
		setupMocks func(t *testing.T) mockSet
		check      func(t *testing.T, admit func() bool)
	}{
		"peer":     {comes(0, func() net.Addr { return tcpAddr("10.1.2.3", 20) }), admits(true)},
		"stranger": {comes(1, func() net.Addr { return tcpAddr("10.9.9.9", 20) }), admits(false)},
		"panic": {comes(1, func() net.Addr { panic("address") }), func(t *testing.T, admit func() bool) {
			require.PanicsWithValue(t, "address", func() { admit() })
		}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)
			tt.check(t, func() bool { return peers{net.IP{10, 1, 2, 3}}.admit(ms.conn) })
		})
	}
}

func Test_expectedPeers_addressInTextForm(t *testing.T) {
	t.Parallel()

	type args struct {
		name string
	}
	type mockSet struct {
		operations *MockOperations
	}

	tests := map[string]struct {
		args args
		want net.IP
	}{
		"IPv4":        {args{"10.1.2.3"}, net.IPv4(10, 1, 2, 3)},
		"mapped IPv4": {args{"::ffff:10.1.2.3"}, net.IPv4(10, 1, 2, 3)},
		"IPv6":        {args{"2001:db8::1"}, net.ParseIP("2001:db8::1")},
		"0.0.0.0":     {args{"0.0.0.0"}, net.IPv4zero},
		"::":          {args{"::"}, net.IPv6zero},
	}
	// The name is not resolved.
	setupMocks := func(t *testing.T) mockSet { return mockSet{NewMockOperations(gomock.NewController(t))} }

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := setupMocks(t)
			state := &state{
				opts:    SOCKS5{resolve: ms.operations.Resolve},
				command: commandRequest{addressType: domainName, addr: []byte(tt.args.name)},
			}

			got, err := expectedPeers(state)
			require.NoError(t, err)
			require.Len(t, got, 1)
			require.True(t, tt.want.Equal(got[0]), "got %v, want %v", got[0], tt.want)
		})
	}
}
