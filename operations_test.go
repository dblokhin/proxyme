package proxyme

import (
	"context"
	"net"
)

//go:generate go run go.uber.org/mock/mockgen@v0.6.0 -source=operations_test.go -destination=mock_operations_test.go -package=proxyme -mock_names=operations=MockOperations,authFunctions=MockAuthFunctions

// operations are the functions by which a command of the client has an effect outside the session. SOCKS5 holds each
// of them in a field of its own, the tests mock them together. The mock is in a test file, so it does not belong to
// the public API.
type operations interface {
	Connect(ctx context.Context, addressType int, addr []byte, port int) (net.Conn, error)
	Listen() (net.Listener, error)
	Resolve(ctx context.Context, name string) ([]net.IP, error)
}

// authFunctions are the functions of Options that authenticate a client.
type authFunctions interface {
	Authenticate(username, password []byte) error
	GSSAPI() (GSSAPI, error)
}
