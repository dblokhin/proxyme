package proxyme

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func Test_parseAddress_unknown(t *testing.T) {
	t.Parallel()

	type args struct {
		addr net.Addr
	}

	tests := map[string]struct {
		args args
	}{
		"none":          {args{nil}},
		"unix":          {args{&net.UnixAddr{Name: "@tunnel", Net: "unix"}}},
		"nil tcp":       {args{(*net.TCPAddr)(nil)}},
		"no ip":         {args{&net.TCPAddr{Port: 7}}},
		"ip of 3 bytes": {args{&net.TCPAddr{IP: net.IP{10, 1, 2}, Port: 7}}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, _, _, err := parseAddress(tt.args.addr)
			require.ErrorIs(t, err, errUnknownAddr)
			require.False(t, peers{net.IP{10, 1, 2, 3}}.include(tt.args.addr),
				"the address is taken for that of an expected peer")
			require.True(t, peers{net.IPv4zero}.include(tt.args.addr),
				"the address is refused although any peer is expected")
		})
	}
}

func Test_parseAddress_mappedIPv4(t *testing.T) {
	t.Parallel()

	addrType, ip, port, err := parseAddress(&net.TCPAddr{IP: net.ParseIP("::ffff:10.1.2.3"), Port: 7})
	require.NoError(t, err)
	require.Equal(t, ipv4, addrType)
	require.Equal(t, net.IP{10, 1, 2, 3}, ip) // in 4 bytes
	require.Equal(t, 7, port)
}
