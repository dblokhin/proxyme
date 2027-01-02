package proxyme_test

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dblokhin/proxyme"
)

// Requirements for the recipe of rules for each client: a program that calls New for each connection knows in Connect
// the username and the address of its client. They check the program in example_rules_test.go, which users copy.
//
// Source of all of them: the owner in issue #44. All tests are meant to be run with -race.

// clientConn is a connection in memory whose client has the given address.
type clientConn struct {
	net.Conn
	remote net.Addr
}

func (c clientConn) RemoteAddr() net.Addr { return c.remote }

// connectAs carries the client's side of a session: it authenticates and asks for CONNECT to port 80 of the host, given
// as a domain name. It returns the status of the reply.
func connectAs(conn io.ReadWriter, username, host string) (byte, error) {
	login := append([]byte{1, byte(len(username))}, username...)
	login = append(login, byte(len(passwords[username])))
	login = append(login, passwords[username]...)
	command := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	command = append(command, 0, 80)

	status := byte(0xff)
	for _, exchange := range []struct {
		request []byte
		reply   int // the size of the reply
	}{
		{[]byte{5, 1, 2}, 2},
		{login, 2},
		{command, len(command)}, // a refusal repeats the address of the command
	} {
		if _, err := conn.Write(exchange.request); err != nil {
			return 0, err
		}
		reply := make([]byte, exchange.reply)
		if _, err := io.ReadFull(conn, reply); err != nil {
			return 0, err
		}
		status = reply[1]
	}
	return status, nil
}

// Each client is judged by its own username and address, also if all of them are in Connect at the same moment.
// A client that the rule refuses gets the reply X'02'.
func TestClientRules_usernameAndAddressReachConnect(t *testing.T) {
	t.Parallel()

	type client struct{ username, addr string }

	clients := []client{
		{"alice", "127.0.0.1:40000"},
		{"alice", "192.0.2.10:40000"},
		{"bob", "192.0.2.10:40001"},
		{"bob", "[2001:db8::1]:40000"},
	}

	synctest.Test(t, func(t *testing.T) {
		var (
			mu       sync.Mutex
			judged   []client
			sessions sync.WaitGroup
			meeting  sync.WaitGroup // ends when every client has reached Connect
		)
		rule := func(username string, addr net.Addr) bool {
			mu.Lock()
			judged = append(judged, client{username, addr.String()})
			mu.Unlock()

			meeting.Done()
			meeting.Wait()
			return false
		}

		meeting.Add(len(clients))
		for _, c := range clients {
			near, far := net.Pipe()
			remote := net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.addr))

			sessions.Go(func() { serve(t.Context(), clientConn{far, remote}, rule) })
			sessions.Go(func() {
				status, err := connectAs(near, c.username, "example.com")
				assert.NoError(t, err)
				assert.Equal(t, byte(2), status, "status of the reply to %v", c)
			})
		}
		sessions.Wait()

		assert.ElementsMatch(t, clients, judged)
	})
}

// The destination is judged by the address to which the name leads, so a name does not hide a private one: the client
// gets X'02', although the rule allows it to use the proxy.
func TestClientRules_destinationIsJudgedAfterDNS(t *testing.T) {
	t.Parallel()

	near, far := net.Pipe()
	client := clientConn{far, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}}

	var session sync.WaitGroup
	session.Go(func() { serve(t.Context(), client, allowed) })

	// a name that is an address in text form needs no DNS
	status, err := connectAs(near, "alice", "127.0.0.1")
	require.NoError(t, err)
	assert.Equal(t, byte(2), status)
	session.Wait()
}

func TestClientRules_onlyPublicDestinations(t *testing.T) {
	t.Parallel()

	tests := map[string]error{
		"192.0.2.7:80":             nil,
		"[2001:db8::7]:80":         nil,
		"127.0.0.1:80":             proxyme.ErrNotAllowed,
		"0.0.0.0:80":               proxyme.ErrNotAllowed,
		"10.1.2.3:80":              proxyme.ErrNotAllowed,
		"192.168.1.1:80":           proxyme.ErrNotAllowed,
		"169.254.169.254:80":       proxyme.ErrNotAllowed,
		"[::1]:80":                 proxyme.ErrNotAllowed,
		"[::]:80":                  proxyme.ErrNotAllowed,
		"[fd00::1]:80":             proxyme.ErrNotAllowed,
		"[fe80::1%eth0]:80":        proxyme.ErrNotAllowed,
		"[::ffff:192.168.1.1]:443": proxyme.ErrNotAllowed,
	}

	for address, want := range tests {
		t.Run(address, func(t *testing.T) {
			t.Parallel()
			require.ErrorIs(t, onlyPublic("tcp", address, nil), want)
		})
	}
}

// Each error of dial leads to the reply that names its reason, a timeout of any kind to X'06' (TTL expired).
func TestClientRules_errorsOfDialGetTheirReply(t *testing.T) {
	t.Parallel()

	expired, cancel := context.WithTimeout(t.Context(), -1)
	defer cancel()
	_, errExpired := new(net.Dialer).DialContext(expired, "tcp", "192.0.2.7:80")
	require.Error(t, errExpired)

	refusedBySystem := func(reason syscall.Errno) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", reason)}
	}

	tests := map[string]struct {
		err, want error
	}{
		"limit of dial":       {errExpired, proxyme.ErrTTLExpired},
		"system gives up":     {refusedBySystem(syscall.ETIMEDOUT), proxyme.ErrTTLExpired},
		"DNS does not answer": {&net.DNSError{IsTimeout: true}, proxyme.ErrTTLExpired},
		"unknown name":        {&net.DNSError{IsNotFound: true}, proxyme.ErrHostUnreachable},
		"no route to host":    {refusedBySystem(syscall.EHOSTUNREACH), proxyme.ErrHostUnreachable},
		"no route to network": {refusedBySystem(syscall.ENETUNREACH), proxyme.ErrNetworkUnreachable},
		"refused":             {refusedBySystem(syscall.ECONNREFUSED), proxyme.ErrConnectionRefused},
		"forbidden":           {&net.OpError{Op: "dial", Err: proxyme.ErrNotAllowed}, proxyme.ErrNotAllowed},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := reasonOf(tt.err)
			require.ErrorIs(t, got, tt.want)
			require.ErrorIs(t, got, tt.err, "the log needs the error of dial too")
		})
	}
}

func TestClientRules_password(t *testing.T) {
	t.Parallel()

	require.NoError(t, authenticate([]byte("alice"), []byte(passwords["alice"])))
	for _, login := range [][2]string{
		{"alice", passwords["bob"]},
		{"alice", ""},
		{"mallory", passwords["alice"]},
		{"mallory", ""},
	} {
		require.Error(t, authenticate([]byte(login[0]), []byte(login[1])), "%q", login)
	}
}
