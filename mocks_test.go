package proxyme

import (
	"bytes"
	"errors"
	"io"
	"net"

	"go.uber.org/mock/gomock"
)

//go:generate go run go.uber.org/mock/mockgen@v0.6.0 -source=mocks_test.go -destination=mock_connections_test.go -package=proxyme -mock_names=plainConn=MockConn,tcpConn=MockTCPConn,directSource=MockDirectSource,tcpListener=MockListener,directDestination=MockDirectDestination
//go:generate go run go.uber.org/mock/mockgen@v0.6.0 -source=auth.go -destination=mock_auth_handler_test.go -package=proxyme -mock_names=authHandler=MockAuthHandler
//go:generate go run go.uber.org/mock/mockgen@v0.6.0 -source=server.go -destination=mock_gssapi_test.go -package=proxyme

// The interfaces below exist only to be mocked. The mocks are in test files, so they do not belong to the public API.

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

var (
	errUnitRead  = errors.New("read failed")
	errUnitWrite = errors.New("write failed")
)

// step is the result of one Read.
type step struct {
	data string
	err  error
}

// expectReads makes the Reads of the connection return the given results one after another. One more Read or one less
// fails the test.
func expectReads(conn *MockConn, steps ...step) {
	calls := make([]any, len(steps))
	for i, s := range steps {
		calls[i] = conn.EXPECT().Read(gomock.Any()).
			DoAndReturn(func(p []byte) (int, error) { return copy(p, s.data), s.err })
	}
	gomock.InOrder(calls...)
}

// expectData makes the connection bring the data and then io.EOF, in whatever pieces it is read.
func expectData(conn *MockConn, data []byte) {
	conn.EXPECT().Read(gomock.Any()).DoAndReturn(bytes.NewReader(data).Read).MinTimes(1)
}
