package proxyme_test

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/dblokhin/proxyme"
)

// passwords of the users. A real program keeps only hashes made for passwords, for example by bcrypt, and compares
// by the function of their package.
var passwords = map[string]string{"alice": "open sesame", "bob": "swordfish"}

// authenticate checks a password in constant time. The hashes have the same length, so the time does not tell
// the length of the password either.
func authenticate(username, password []byte) error {
	want, known := passwords[string(username)]
	wantHash, gotHash := sha256.Sum256([]byte(want)), sha256.Sum256(password)

	if subtle.ConstantTimeCompare(wantHash[:], gotHash[:]) != 1 || !known {
		return errors.New("wrong username or password")
	}
	return nil
}

// allowed holds the rules: alice may use the proxy only from the local machine, bob from everywhere.
func allowed(username string, client net.Addr) bool {
	switch username {
	case "alice":
		addr, ok := client.(*net.TCPAddr)
		return ok && addr.IP.IsLoopback()
	case "bob":
		return true
	default:
		return false
	}
}

// serve carries the session of one client. It calls New for this client alone, so the functions of Options know whom
// they serve.
func serve(ctx context.Context, conn net.Conn, allowed func(username string, client net.Addr) bool) {
	var user string // set by Authenticate, which always ends before Connect is called

	socks5, err := proxyme.New(proxyme.Options{
		Authenticate: func(username, password []byte) error {
			if err := authenticate(username, password); err != nil {
				return err
			}
			user = string(username) // a copy
			return nil
		},
		Connect: func(addressType int, addr []byte, port int) (net.Conn, error) {
			if !allowed(user, conn.RemoteAddr()) {
				return nil, fmt.Errorf("%w: %q from %s", proxyme.ErrNotAllowed, user, conn.RemoteAddr())
			}
			return dial(ctx, addressType, addr, port)
		},
	})
	if err != nil {
		log.Printf("new: %v", err)
		_ = conn.Close()
		return
	}

	// Handle closes conn
	socks5.HandleContext(ctx, conn, func(err error) {
		// %q, because the error may contain a domain name that the client has sent, with a line break in it
		log.Printf("%s: %q", conn.RemoteAddr(), err)
	})
}

// dial connects to the destination. ConnectTimeout does not apply to a Connect of your own, so dial has its own limit.
func dial(ctx context.Context, addressType int, addr []byte, port int) (net.Conn, error) {
	host := net.IP(addr).String()
	if addressType == 3 { // a domain name
		host = string(addr)
	}

	dialer := net.Dialer{Timeout: 10 * time.Second, Control: onlyPublic}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, reasonOf(err)
	}
	return conn, nil
}

// onlyPublic refuses the addresses of the proxy itself and of its private networks. Dialer calls it after DNS for each
// address that it is about to connect to, so a domain name cannot hide such an address. Add other networks that
// the clients must not reach.
func onlyPublic(_, address string, _ syscall.RawConn) error {
	addr, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if ip := addr.Addr().Unmap(); !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return fmt.Errorf("%w: %s is not public", proxyme.ErrNotAllowed, ip)
	}
	return nil
}

// reasonOf adds to an error of Dialer the error of the package that selects the reply. Without it the client gets
// X'01' (general failure). An error of onlyPublic has its reason already.
func reasonOf(err error) error {
	var (
		timeout net.Error
		dns     *net.DNSError
	)

	switch {
	case errors.As(err, &timeout) && timeout.Timeout():
		return fmt.Errorf("%w: %w", proxyme.ErrTTLExpired, err)
	case errors.As(err, &dns), errors.Is(err, syscall.EHOSTUNREACH):
		return fmt.Errorf("%w: %w", proxyme.ErrHostUnreachable, err)
	case errors.Is(err, syscall.ENETUNREACH):
		return fmt.Errorf("%w: %w", proxyme.ErrNetworkUnreachable, err)
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("%w: %w", proxyme.ErrConnectionRefused, err)
	default:
		return err
	}
}

// Rules for each user and client address: call New for each connection. Connect also refuses destinations by the address
// that DNS has returned.
func Example_rulesForEachClient() {
	ls, err := net.Listen("tcp", "127.0.0.1:1080")
	if err != nil {
		log.Fatal(err)
	}

	for {
		conn, err := ls.Accept()
		if err != nil {
			// for example too many open files: the sessions that are running go on
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}

		go serve(context.Background(), conn, allowed)
	}
}
