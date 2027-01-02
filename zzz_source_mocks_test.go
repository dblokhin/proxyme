package proxyme

import (
	"context"
	"io"
	"net"
)

//go:generate go run go.uber.org/mock/mockgen@v0.6.0 -source=zzz_source_mocks_test.go -destination=zzz_generated_mocks_test.go -package=proxyme -mock_names=plainConn=MockConn,tcpConn=MockTCPConn,directSource=MockDirectSource,tcpListener=MockListener,directDestination=MockDirectDestination,operations=MockOperations,authFunctions=MockAuthFunctions,anyAuthHandler=MockAuthHandler,anyGSSAPI=MockGSSAPI

// All mocks of the package come from this file. To mock one more interface, declare it here, name its mock in
// -mock_names above and run go generate. An interface of the library is embedded, so that its methods are declared only
// once. The mocks are in a test file, so they do not belong to the public API.

// plainConn is the least that Handle demands of a client connection. It has no CloseWrite.
type plainConn interface {
	io.ReadWriteCloser
}

// tcpConn is a connection that can end its sending direction alone, as *net.TCPConn can.
type tcpConn interface {
	net.Conn
	CloseWrite() error
}

// directSource is a source that io.Copy can pass on without reading it.
type directSource interface {
	io.Reader
	io.WriterTo
}

// tcpListener is a listener for BIND. Its address may be of any kind.
type tcpListener interface {
	net.Listener
}

// directDestination is a destination that io.Copy lets copy by itself, as *net.TCPConn does.
type directDestination interface {
	io.Writer
	io.ReaderFrom
}

// operations are the functions by which a command of the client has an effect outside the session. SOCKS5 holds each
// of them in a field of its own, the tests mock them together.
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

// anyAuthHandler is a way to authenticate a client.
type anyAuthHandler interface {
	authHandler
}

// anyGSSAPI is an implementation of GSSAPI by the user of the library.
type anyGSSAPI interface {
	GSSAPI
}
