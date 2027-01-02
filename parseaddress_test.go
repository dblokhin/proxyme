package proxyme

import (
	"errors"
	"net"
	"testing"
)

func Test_parseAddress_unknown(t *testing.T) {
	tests := []struct {
		name string
		addr net.Addr
	}{
		{"none", nil},
		{"unix", &net.UnixAddr{Name: "@tunnel", Net: "unix"}},
		{"nil tcp", (*net.TCPAddr)(nil)},
		{"no ip", &net.TCPAddr{Port: 7}},
		{"ip of 3 bytes", &net.TCPAddr{IP: net.IP{10, 1, 2}, Port: 7}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, _, err := parseAddress(tt.addr); !errors.Is(err, errUnknownAddr) {
				t.Errorf("parseAddress() error = %v, want %v", err, errUnknownAddr)
			}
			if (peers{net.IP{10, 1, 2, 3}}).include(tt.addr) {
				t.Error("the address is taken for that of an expected peer")
			}
			if !(peers{net.IPv4zero}).include(tt.addr) {
				t.Error("the address is refused although any peer is expected")
			}
		})
	}
}

func Test_parseAddress_mappedIPv4(t *testing.T) {
	addrType, ip, port, err := parseAddress(&net.TCPAddr{IP: net.ParseIP("::ffff:10.1.2.3"), Port: 7})
	if err != nil || addrType != ipv4 || len(ip) != net.IPv4len || ip.String() != "10.1.2.3" || port != 7 {
		t.Errorf("parseAddress() = %v, %v, %v, %v", addrType, ip, port, err)
	}
}
