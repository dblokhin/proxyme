package proxyme

import (
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// silentTarget returns an address that does not answer a connection attempt: the queue of its listener is full,
// and Linux then ignores further attempts.
func silentTarget(t *testing.T) *net.TCPAddr {
	t.Helper()
	ls := listenLocal(t)

	raw, err := ls.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatalf("raw listener: %v", err)
	}
	var listenErr error
	if err := raw.Control(func(fd uintptr) { listenErr = syscall.Listen(int(fd), 0) }); err != nil || listenErr != nil {
		t.Fatalf("shorten the queue: %v, %v", err, listenErr)
	}

	for range 10 {
		conn, err := net.DialTimeout("tcp", ls.Addr().String(), 100*time.Millisecond)
		if err != nil {
			return ls.Addr().(*net.TCPAddr)
		}
		t.Cleanup(func() { _ = conn.Close() })
	}
	t.Fatal("the queue of the listener does not fill up")
	return nil
}

// If the default connect has no connection within ConnectTimeout, the client gets the reply X'06' (TTL expired),
// and Handle returns. Here the remote server does not answer.
// Reason: the limit of the operating system is minutes long.
// Source: follows from issue #6, the status was chosen by the agents.
func TestConnectTimeout_limitsSilentServer(t *testing.T) {
	forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		target := silentTarget(t)
		socks5 := newSOCKS5(t, Options{ConnectTimeout: shortLimit})
		s := startSession(t, socks5.Handle, wrap)
		s.greet()
		s.send(commandTo(connect, target)...)

		s.expectReply(ttlExpired)
		s.expectOneError(os.ErrDeadlineExceeded)
		s.expectNotBefore(shortLimit)
	})
}
