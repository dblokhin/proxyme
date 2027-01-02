package proxyme

import (
	"context"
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

// The default connect reaches a host as long as one of its addresses answers, although an earlier one is silent: the
// time until ConnectTimeout is divided among the addresses of one family. The client gets X'00' before the limit, and
// data is relayed.
// Reason: otherwise a silent first address takes the whole limit, and the client is refused although the host can be
// reached.
// Source: issue #40, agreed to by the owner. net.Dialer divides the time, the library does not try addresses itself. It
// gives an address at least 2 seconds, so with a ConnectTimeout below 4 seconds only the limit as a whole is promised.
//
// Only the real dialer over real connections can show this, so the test waits for real time. The handler comes from New,
// because New chooses the dialer.
func TestConnectTimeout_silentAddressLeavesTimeForNext(t *testing.T) {
	t.Parallel()
	const limit = 4 * time.Second

	target := silentTarget(t)
	ls, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: twoLocalAddresses[1], Port: target.Port})
	require.NoError(t, err, "listen on the second address")
	t.Cleanup(func() { _ = ls.Close() })
	svc, err := New(Options{AllowNoAuth: true, ConnectTimeout: limit})
	require.NoError(t, err)

	s := startSession(t, svc.Handle, clientKinds[0].wrap)
	s.greet()
	s.send(connectToPort(ownName(t, twoAddressName), target.Port)...)

	s.expectReply(succeeded)
	require.Less(t, time.Since(s.start), limit, "time until the reply")
	server := accept(t, ls)
	expectRelayed(t, s.client, server)
	expectRelayed(t, server, s.client)
}

// If the first address of a name is silent and the next one refuses the connection, the client gets X'06' (TTL expired)
// before ConnectTimeout, and onError gets an error that matches ErrTTLExpired.
// Reason: net.Dialer reports the error of the first address, which has not answered in its share of the time. To the
// client this is the same as a silent host.
// Source: issue #40, agreed to by the owner.
func TestConnectTimeout_silentAddressAndRefusal(t *testing.T) {
	t.Parallel()
	const limit = 4 * time.Second

	target := silentTarget(t) // nobody listens on this port of the second address
	svc, err := New(Options{AllowNoAuth: true, ConnectTimeout: limit})
	require.NoError(t, err)

	s := startSession(t, svc.Handle, clientKinds[0].wrap)
	s.greet()
	s.send(connectToPort(ownName(t, twoAddressName), target.Port)...)

	s.expectResult(sessionResult{status: ttlExpired, err: ErrTTLExpired})
	require.Less(t, time.Since(s.start), limit, "time until the end of the session")
}

// connectToPort is connectToDomain with a port.
func connectToPort(name string, port int) []byte {
	request := connectToDomain(name)
	return append(request[:len(request)-2], byte(port>>8), byte(port))
}

// What ends the default connect has one meaning, also if the real dialer notices it at the same moment as the library:
//   - ConnectTimeout: X'06' (TTL expired) and an error that matches os.ErrDeadlineExceeded.
//   - The end of the context of HandleContext, by its deadline or by a cancellation: no reply and an error that matches
//     ctx.Err().
//   - Both at the same time: one of these two, as a whole.
//
// Reason: the client and the program must not get another result now and then. The dialer reports a deadline in several
// forms, and which one comes is a matter of chance.
// Source: issue #40, agreed to by the owner.
//
// Each case runs many sessions at the same time, because the order of the events is a matter of chance, too.
func TestConnectTimeout_silentServerGivesOneResult(t *testing.T) {
	t.Parallel()
	const never = time.Hour

	tests := map[string]struct {
		limit, deadline, cancel time.Duration // after the start
		allowed                 []sessionResult
	}{
		"limit":                     {shortLimit, never, never, []sessionResult{limitExpired}},
		"deadline of session":       {never, shortLimit, never, []sessionResult{sessionDeadline}},
		"cancellation":              {never, never, shortLimit, []sessionResult{sessionCancelled}},
		"limit and session at once": {shortLimit, shortLimit, never, []sessionResult{limitExpired, sessionDeadline}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			target := silentTarget(t)
			svc, err := New(Options{AllowNoAuth: true, ConnectTimeout: tt.limit})
			require.NoError(t, err)

			for range attempts {
				t.Run("session", func(t *testing.T) {
					t.Parallel()
					ctx, cancel := context.WithTimeout(t.Context(), tt.deadline)
					defer cancel()
					defer time.AfterFunc(tt.cancel, cancel).Stop()

					s := startSession(t, with(ctx, svc), clientKinds[0].wrap)
					s.greet()
					s.send(commandTo(connect, target)...)
					s.expectResult(tt.allowed...)
				})
			}
		})
	}
}
