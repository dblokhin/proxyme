package proxyme

import (
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// silentTarget returns an address that does not answer a connection attempt: the queue of its listener is full,
// and Linux then ignores further attempts.
func silentTarget(t *testing.T) *net.TCPAddr {
	t.Helper()
	ls := listenLocal(t)

	raw, err := ls.(*net.TCPListener).SyscallConn()
	require.NoError(t, err, "raw listener")
	var listenErr error
	require.NoError(t, raw.Control(func(fd uintptr) { listenErr = syscall.Listen(int(fd), 0) }), "raw listener")
	require.NoError(t, listenErr, "shorten the queue")

	for range 10 {
		// Nothing but an attempt without an answer shows that the queue is full.
		conn, err := net.DialTimeout("tcp", ls.Addr().String(), 100*time.Millisecond)
		if err != nil {
			return ls.Addr().(*net.TCPAddr)
		}
		t.Cleanup(func() { _ = conn.Close() })
	}
	require.Fail(t, "the queue of the listener does not fill up")
	return nil
}

// If the default connect has no connection within ConnectTimeout, the client gets the reply X'06' (TTL expired),
// and Handle returns. Here the remote server does not answer.
// Reason: the limit of the operating system is minutes long.
// Source: follows from issue #6, the status was chosen by the agents.
//
// Only the real network has a server that does not answer, so the limit is a real one and short. The handler comes
// from New, because New chooses the default connect.
func TestConnectTimeout_limitsSilentServer(t *testing.T) {
	t.Parallel()

	forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
		target := silentTarget(t)
		svc, err := New(Options{AllowNoAuth: true, ConnectTimeout: shortLimit})
		require.NoError(t, err)

		s := startSession(t, svc.Handle, wrap)
		s.greet()
		s.send(commandTo(connect, target)...)

		s.expectReply(ttlExpired)
		s.expectOneError(os.ErrDeadlineExceeded)
		s.expectNotBefore(shortLimit)
	})
}
