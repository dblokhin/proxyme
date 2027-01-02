package proxyme

import (
	"net"
	"testing"
)

func Test_peers_include(t *testing.T) {
	tcp := func(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 20} }
	v4 := net.IP{10, 1, 2, 3}

	tests := []struct {
		name  string
		peers peers
		addr  net.Addr
		want  bool
	}{
		{"same ipv4, peer in 16 bytes", peers{v4}, tcp("10.1.2.3"), true},
		{"same ipv4, request in 16 bytes", peers{v4.To16()}, &net.TCPAddr{IP: v4}, true},
		{"other ipv4", peers{v4}, tcp("10.9.9.9"), false},
		{"same ipv6", peers{net.ParseIP("2001:db8::1")}, tcp("2001:db8::1"), true},
		{"other ipv6", peers{net.ParseIP("2001:db8::1")}, tcp("2001:db8::2"), false},
		{"second of several", peers{net.ParseIP("2001:db8::1"), v4}, tcp("10.1.2.3"), true},
		{"any, 0.0.0.0", peers{net.IPv4zero.To4()}, tcp("2001:db8::1"), true},
		{"any, ::", peers{net.IPv6unspecified}, tcp("10.1.2.3"), true},
		{"any, mapped 0.0.0.0", peers{net.IPv4zero.To16()}, tcp("10.1.2.3"), true},
		{"not a tcp address", peers{v4}, &net.UDPAddr{IP: v4}, false},
		{"no address at all", peers{v4}, nil, false},
		{"any, not a tcp address", peers{net.IPv4zero}, &net.UnixAddr{}, true},
		{"nobody", nil, tcp("10.1.2.3"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.peers.include(tt.addr); got != tt.want {
				t.Errorf("include() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_expectedPeers_addressInTextForm(t *testing.T) {
	for _, name := range []string{"10.1.2.3", "::ffff:10.1.2.3", "2001:db8::1", "0.0.0.0", "::"} {
		// resolve is not set: a call of it would panic
		got, err := expectedPeers(&state{command: commandRequest{addressType: domainName, addr: []byte(name)}})
		if err != nil || len(got) != 1 || !got[0].Equal(net.ParseIP(name)) {
			t.Errorf("%s: got %v, %v", name, got, err)
		}
	}
}
