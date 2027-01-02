package proxyme

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// Most sessions of these tests run in a bubble of testing/synctest over connections in memory. So a limit has the size
// that users have and is measured exactly, "at once" means without any time, and time.Sleep only passes time on the fake
// clock. What only real TCP can show runs on real connections: a reset, data that is not sent yet when a connection is
// closed, the end of one direction of a socket, and relaying by the kernel, which the library may use without an idle
// limit. Such a test waits for events, its deadlines only guard against hanging. All tests are meant to be run with -race.

// lastPart is how much data a receiver holds back to keep it on its way through the proxy. It fits into the buffers.
const lastPart = 1 << 20

// receiveLate reads everything from conn like io.ReadAll, but takes the last part of the size bytes only after ended is
// closed. It may run in its own goroutine.
func receiveLate(conn net.Conn, size int, ended <-chan struct{}) ([]byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(patience))
	data := make([]byte, size-lastPart)
	if _, err := io.ReadFull(conn, data); err != nil {
		return nil, err
	}
	select {
	case <-ended:
	case <-time.After(patience):
		return nil, errors.New("the other side cannot finish sending")
	}
	_ = conn.SetReadDeadline(time.Now().Add(patience))
	rest, err := io.ReadAll(conn)
	return append(data, rest...), err
}

// A client may close its connection right after sending. Everything it has sent
// must reach the remote server, even if the server reads slower than the client writes.
func TestConnect_deliversAllDataAfterClientClose(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		check func(t *testing.T, s *openTunnel)
	}{
		"server has not finished sending": {func(t *testing.T, s *openTunnel) {
			data, sent, closed := pattern(16<<20), make(chan error, 1), make(chan struct{})
			_ = s.client.SetWriteDeadline(time.Now().Add(patience))
			go func() {
				defer close(closed)
				_, err := s.client.Write(data)
				sent <- errors.Join(err, s.client.Close())
			}()

			got, err := receiveLate(s.server, len(data), closed)
			require.NoError(t, err, "the remote server got %d bytes", len(got))
			require.NoError(t, <-sent, "send and close")
			expectSame(t, got, data)
		}},
		// With the close of the client both directions have ended, so the proxy closes the connection to the server while
		// all data is still on its side.
		"server has finished sending": {func(t *testing.T, s *openTunnel) {
			endFirst(t, s.server, s.client.(endingConn))
			data := pattern(lastPart)
			_ = s.client.SetWriteDeadline(time.Now().Add(patience))
			_, err := s.client.Write(data)
			require.NoError(t, err, "client write")
			require.NoError(t, s.client.Close())

			s.expectReturn() // the server has read nothing before
			expectStream(t, s.server, data)
		}},
	}

	for limitName, limit := range map[string]time.Duration{"idle limit": 0, "no idle limit": -1} {
		for name, tt := range tests {
			tunnel{command: connect, overTCP: true, idleTimeout: limit}.run(t, name+", "+limitName,
				func(t *testing.T, o tunnel) { tt.check(t, o.open(t)) })
		}
	}
}

// The tests TestHalfClose_* hold the promises about a side, the client or the remote server, that ends its sending
// direction while the session relays data: it has nothing more to send (a TCP FIN), but it can still read.
// Source of all of them: issue #7. "Follows" and "chosen by the agents" in their comments refer to it.

// firstSides tells for each name whether the client is the side that finishes sending first.
var firstSides = map[string]bool{"client first": true, "remote server first": false}

// endFirst lets the first side finish sending and checks that the second one learns it.
func endFirst(t *testing.T, first, second endingConn) {
	t.Helper()
	require.NoError(t, first.CloseWrite())
	expectStream(t, second, nil)
}

// A client that has finished sending still gets the whole answer, with the default options and the default connect.
// Reason: protocols that mark the end of a request by the end of the stream lose the answer otherwise.
// Source: follows.
//
// The handler comes from New, because New chooses the defaults.
func TestHalfClose_clientGetsAnswerAfterEndOfRequest(t *testing.T) {
	t.Parallel()

	svc, err := New(Options{AllowNoAuth: true})
	require.NoError(t, err)
	target := listenLocal(t)

	s := startSession(t, svc.Handle, clientKinds[0].wrap)
	s.greet()
	s.send(commandTo(connect, target.Addr().(*net.TCPAddr))...)
	s.expectReply(succeeded)
	server := accept(t, target)

	require.NoError(t, sendAndEnd(s.client.(endingConn), []byte("request")))
	expectStream(t, server, []byte("request"))

	answer, sent := pattern(1<<20), make(chan error, 1)
	_ = server.SetWriteDeadline(time.Now().Add(patience))
	go func() {
		_, err := server.Write(answer)
		sent <- errors.Join(err, server.Close())
	}()
	expectStream(t, s.client, answer)
	require.NoError(t, <-sent, "send the answer")
	require.Empty(t, s.expectReturn(), "onError was called")
}

// When one side ends its sending direction during relaying, after CONNECT or BIND, and goes on reading, the other
// side gets every byte sent so far and then the end of the stream. Its connection stays open, and everything that
// it sends afterwards arrives.
// Reason: the directions of TCP are independent, for the client and for the remote server alike.
// Source: follows.
//
// This needs a method CloseWrite() error only of the connection that has to pass the end on. What the connection
// is from which the end came does not matter.
// Reason: nothing else is needed to keep the session.
// Source: chosen by the agents.
//
// When the other side has finished too, both connections are closed, Handle returns, and onError is not called.
// Reason: it is the normal end of a session.
// Source: follows.
func TestHalfClose_otherDirectionGoesOn(t *testing.T) {
	t.Parallel()
	early, late := []byte("request"), pattern(1<<20)

	// Both connections are *net.TCPConn. Here the late data is still on its way when the proxy closes them.
	for name, o := range tunnels(true) {
		for firstName, clientFirst := range firstSides {
			o.run(t, "real TCP, "+name+", "+firstName, func(t *testing.T, o tunnel) {
				s := o.open(t)
				first, second := s.ends(clientFirst)
				passOn(t, first, second, early)
				require.NoError(t, sendAndEnd(second, late))
				s.expectFinished() // the first side has read nothing before
				expectStream(t, first, late)
			})
		}
	}

	// In memory the connection that passes the end on has a CloseWrite of its own.
	goesOn := func(clientFirst bool) func(t *testing.T, o tunnel) {
		return func(t *testing.T, o tunnel) {
			s := o.open(t)
			first, second := s.ends(clientFirst)
			passOn(t, first, second, early)
			time.Sleep(DefaultIdleTimeout / 2)
			passOn(t, second, first, late)
			s.expectFinished()
		}
	}
	for name, o := range tunnels(false) {
		for _, from := range clientKinds {
			o := o
			o.client = from.wrap
			o.run(t, name+", from client, "+from.name, goesOn(true))
		}
		ends := connKind{"own CloseWrite", func(c net.Conn) net.Conn { return c }}
		for _, from := range append([]connKind{ends}, notEndingKinds...) {
			o := o
			o.server = from.wrap
			o.run(t, name+", from remote server, "+from.name, goesOn(false))
		}
	}
}

// If both sides finish sending while much data is on its way in both directions, all of it is delivered first.
// Then both connections are closed, Handle returns, and onError is not called.
// Reason: it is the normal end of a session, whichever side finishes first.
// Source: follows.
func TestHalfClose_bothSidesAtTheSameTime(t *testing.T) {
	t.Parallel()

	for name, o := range tunnels(true) {
		o.run(t, name, func(t *testing.T, o tunnel) {
			s := o.open(t)
			client, server := s.ends(true)
			upload, download := pattern(8<<20), pattern(6<<20)

			var uploadErr, downloadErr error // to be read after bothEnded is closed
			var senders sync.WaitGroup
			senders.Go(func() { uploadErr = sendAndEnd(client, upload) })
			senders.Go(func() { downloadErr = sendAndEnd(server, download) })
			bothEnded := make(chan struct{})
			go func() {
				senders.Wait()
				close(bothEnded)
			}()

			var uploaded []byte
			received := make(chan error, 1)
			go func() {
				var err error
				uploaded, err = receiveLate(server, len(upload), bothEnded)
				received <- err
			}()
			downloaded, err := receiveLate(client, len(download), bothEnded)
			require.NoError(t, err, "the client did not get the download")
			expectSame(t, downloaded, download)
			require.NoError(t, <-received, "the remote server did not get the upload")
			expectSame(t, uploaded, upload)
			require.NoError(t, uploadErr, "send the upload")
			require.NoError(t, downloadErr, "send the download")
			s.expectFinished()
		})
	}
}

// If the connection to the client fails, which is anything but the end of the stream, the session ends without waiting
// for the remote server or for IdleTimeout: both connections are closed, and Handle returns. This also holds if the
// remote server has finished sending before.
// Reason: nobody is left to get the answer, and a session without a client must not stay.
// Source: chosen by the agents.
//
// If the connection to the remote server fails after the client has finished sending, the session ends in the same way.
// Reason: nothing more can come from either side.
// Source: chosen by the agents.
func TestHalfClose_failureEndsSession(t *testing.T) {
	t.Parallel()

	// The side that fails is called broken, the other one only waits.
	fails := func(clientBroken bool, act func(t *testing.T, broken, other endingConn)) func(t *testing.T, o tunnel) {
		return func(t *testing.T, o tunnel) {
			s := o.open(t)
			expectRelayed(t, s.client, s.server)
			expectRelayed(t, s.server, s.client)

			broken, other := s.ends(clientBroken)
			act(t, broken, other)
			if o.overTCP {
				s.expectReleased()
				return
			}
			expectAfter(t, 0, func() { s.expectReleased() })
		}
	}
	resetAfterEnd := func(t *testing.T, broken, other endingConn) {
		endFirst(t, other, broken)
		reset(broken.(*net.TCPConn))
	}

	tests := map[string]struct {
		clientBroken bool
		act          func(t *testing.T, broken, other endingConn)
	}{
		"client, reset": {true, func(_ *testing.T, broken, _ endingConn) { reset(broken.(*net.TCPConn)) }},
		"client, reset after the remote server has finished": {true, resetAfterEnd},
		"remote server, reset after the client has finished": {false, resetAfterEnd},
		"client, closed while the remote server sends": {true, func(t *testing.T, broken, other endingConn) {
			require.NoError(t, broken.Close())
			expectStream(t, other, nil)
			_ = other.SetWriteDeadline(time.Now().Add(patience))
			var err error
			for err == nil {
				_, err = other.Write([]byte("data"))
			}
			require.NotErrorIs(t, err, os.ErrDeadlineExceeded, "the proxy still holds the connection of the remote server")
		}},
	}
	for name, tt := range tests {
		for tunnelName, o := range tunnels(true) {
			o.run(t, name+", "+tunnelName, fails(tt.clientBroken, tt.act))
		}
	}

	// The proxy sees the end of the client as a failure.
	for tunnelName, o := range tunnels(false) {
		o.client = func(c net.Conn) io.ReadWriteCloser { return truncate(c) }
		o.run(t, "client, unexpected end, "+tunnelName, fails(true,
			func(t *testing.T, broken, _ endingConn) { require.NoError(t, broken.CloseWrite()) }))
	}
}

// One side ends its sending direction, but the connection to the other side cannot end only its sending direction:
// it has no method CloseWrite() error, or the method returns an error. Then the other side gets every byte sent
// so far, both connections are closed, and Handle returns. onError is not called.
// Reason: closing is the only way left to tell the other side about the end. Without it, a download that ends with
// the connection would hang until IdleTimeout.
// Source: chosen by the agents.
//
// There is one exception: if the other side is still sending at this moment, it may lose the end of the data. The session
// ends at this moment all the same. It also ends at this moment if the connection to the remote server has failed and
// its data has come to an end. Then onError is not called if the server is gone, see
// TestServerFailure_clientGetsWholeAnswer.
// Reason: the system drops what a side has not got yet if its connection is closed while it is sending. Waiting for it
// would delay the end of every download over such a connection. The remedy is to give the connection the method.
// Source: the owner, issue #27.
func TestHalfClose_closesConnectionThatCannotPassEndOn(t *testing.T) {
	t.Parallel()

	closes := func(clientFirst bool) func(t *testing.T, o tunnel) {
		return func(t *testing.T, o tunnel) {
			s := o.open(t)
			first, second := s.ends(clientFirst)
			expectAfter(t, 0, func() {
				passOn(t, first, second, pattern(1<<20))
				s.expectFinished() // although the second side has not finished
			})
		}
	}

	closesWhileOtherSends := func(clientFirst bool) func(t *testing.T, o tunnel) {
		return func(t *testing.T, o tunnel) {
			s := o.open(t)
			first, second := s.ends(clientFirst)
			sendUntilClosed(t, second)
			expectAfter(t, 0, func() {
				require.NoError(t, first.CloseWrite())
				s.expectFinished()
			})
		}
	}
	closesAfterFailure := func(t *testing.T, o tunnel) {
		s := o.open(t)
		sendUntilClosed(t, s.client)
		expectAfter(t, 0, func() {
			require.NoError(t, sendAndClose(s.server, []byte("answer")))
			expectStream(t, s.client, []byte("answer"))
			s.expectFinished()
		})
	}

	for name, o := range tunnels(false) {
		for _, kind := range notEndingKinds {
			toServer, toClient := o, o
			toServer.server = kind.wrap
			toServer.run(t, name+", to remote server, "+kind.name, closes(true))
			toServer.run(t, name+", to remote server that sends, "+kind.name, closesWhileOtherSends(true))
			toClient.client = func(c net.Conn) io.ReadWriteCloser { return kind.wrap(c) }
			toClient.run(t, name+", to client, "+kind.name, closes(false))
			toClient.run(t, name+", to client that sends, "+kind.name, closesWhileOtherSends(false))
			toClient.run(t, name+", to client after a failure, "+kind.name, closesAfterFailure)
		}
		o.client = func(c net.Conn) io.ReadWriteCloser { return struct{ io.ReadWriteCloser }{c} }
		o.run(t, name+", to client, not a net.Conn", closes(false))
	}
}

// After one side has finished sending, IdleTimeout stays the only limit. Bytes that pass in the remaining direction
// keep the session. When none has passed for IdleTimeout, both connections are closed, onError gets one error that
// matches os.ErrDeadlineExceeded, and Handle returns.
// Reason: such a session must not stay forever, and IdleTimeout already says how long a silent session may stay.
// Source: follows. That there is no separate, shorter limit was chosen by the agents, because it would cut off
// a server that computes its answer for a long time.
func TestHalfClose_idleTimeoutApplies(t *testing.T) {
	t.Parallel()

	for name, command := range relayCommands {
		for firstName, clientFirst := range firstSides {
			tunnel{command: command}.run(t, name+", "+firstName, func(t *testing.T, o tunnel) {
				s := o.open(t)
				first, second := s.ends(clientFirst)
				endFirst(t, first, second)

				for range 24 {
					time.Sleep(DefaultIdleTimeout - time.Nanosecond)
					expectRelayed(t, second, first)
				}
				expectAfter(t, DefaultIdleTimeout, func() {
					s.expectOneError(os.ErrDeadlineExceeded)
					s.expectReleased()
				})
			})
		}
	}
}

// The end of a direction does not count as a byte: IdleTimeout runs on from the last byte before it.
// Reason: the limit says how long a session may relay no byte.
// Source: follows.
func TestHalfClose_endDoesNotExtendIdleTimeout(t *testing.T) {
	t.Parallel()
	const pause = DefaultIdleTimeout * 2 / 3 // between the last byte and the end of the direction

	for name, clientFirst := range firstSides {
		tunnel{command: connect}.run(t, name, func(t *testing.T, o tunnel) {
			s := o.open(t)
			first, second := s.ends(clientFirst)
			expectRelayed(t, first, second)
			time.Sleep(pause)
			endFirst(t, first, second)
			expectAfter(t, DefaultIdleTimeout-pause, func() { s.expectOneError(os.ErrDeadlineExceeded) })
		})
	}
}

// When the context of HandleContext ends after one side has finished sending, both connections are closed, onError
// is called once with an error that matches ctx.Err(), and HandleContext returns.
// Reason: the program must be able to stop a session in whatever phase it is.
// Source: follows.
//
// Without an idle limit the connections are real ones, because then the kernel may relay them.
func TestHalfClose_endOfContextStopsSession(t *testing.T) {
	t.Parallel()

	for name, o := range tunnels(false) {
		o.overTCP = o.idleTimeout < 0
		for firstName, clientFirst := range firstSides {
			o.run(t, name+", "+firstName, func(t *testing.T, o tunnel) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				o.ctx = ctx
				s := o.open(t)
				first, second := s.ends(clientFirst)
				endFirst(t, first, second)
				expectRelayed(t, second, first)
				cancel()

				stops := func() {
					s.expectOneError(context.Canceled)
					s.expectReleased()
					expectClosed(t, "side that has finished sending", first)
				}
				if o.overTCP {
					stops()
					return
				}
				expectAfter(t, 0, stops)
			})
		}
	}
}

// The promises about the end of one direction also hold for a client that has authenticated by GSSAPI: the other
// direction goes on if the connection beneath has a method CloseWrite() error that succeeds, otherwise the session
// ends with the connection.
// Reason: the GSSAPI wrapper is a detail of the library and must not take the ability away.
// Source: chosen by the agents.
func TestHalfClose_GSSAPI(t *testing.T) {
	t.Parallel()

	for name, limit := range map[string]time.Duration{"idle limit": 0, "no idle limit": -1} {
		o := tunnel{command: connect, gss: true, idleTimeout: limit}

		o.run(t, name+", client first", func(t *testing.T, o tunnel) {
			s := o.open(t)
			client, server := s.ends(true)
			passOn(t, client, server, []byte("request"))
			time.Sleep(DefaultIdleTimeout / 2)
			passOn(t, server, client, pattern(1<<20))
			s.expectFinished()
		})

		o.run(t, name+", remote server first, client can pass the end on", func(t *testing.T, o tunnel) {
			s := o.open(t)
			client, server := s.ends(true)
			endFirst(t, server, client)
			time.Sleep(DefaultIdleTimeout / 2)
			expectRelayed(t, client, server) // a message of its own
			passOn(t, client, server, []byte("upload"))
			s.expectFinished()
		})

		for _, kind := range notEndingKinds {
			o := o
			o.client = func(c net.Conn) io.ReadWriteCloser { return kind.wrap(c) }
			o.run(t, name+", remote server first, client "+kind.name, func(t *testing.T, o tunnel) {
				s := o.open(t)
				client, server := s.ends(true)
				expectAfter(t, 0, func() {
					endFirst(t, server, client)
					s.expectFinished() // although the client has not finished
				})
			})
		}
	}
}

// The tests TestServerFailure_* hold the promises about a connection to the remote server, or to the peer that BIND has
// accepted, that fails while the session relays data: writing to it fails, for example because the server has answered
// and closed, or reading from it fails with anything but the end of the stream. Source of all of them: issue #27.
// "The owner" and "chosen by the agents" in their comments refer to it.

// serverFailureLimit is how long a session may last after the connection to the remote server has failed.
const serverFailureLimit = 30 * time.Second

// sendAndClose sends data and closes the connection. It may run in its own goroutine.
func sendAndClose(conn net.Conn, data []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(patience))
	_, err := conn.Write(data)
	return errors.Join(err, conn.Close())
}

// sendUntilClosed keeps sending from conn in the background until the connection is closed. This is for connections in
// memory, where a Write waits until the proxy takes the data.
func sendUntilClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.SetWriteDeadline(time.Time{})) // an earlier one would end the sending
	ended := make(chan struct{})
	t.Cleanup(func() {
		_ = conn.Close()
		<-ended
	})
	go func() {
		defer close(ended)
		for {
			if _, err := conn.Write([]byte("upload")); err != nil {
				return
			}
			time.Sleep(time.Second) // without a pause the fake clock would stand still while the proxy drops the data
		}
	}()
}

// stopReading makes this end of a connection in memory refuse everything that the proxy writes to it. It can still send.
func stopReading(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.(*memoryConn).in.Close())
}

// serverKinds are connections to the remote server: what CloseWrite does must not decide how a failure is treated.
var serverKinds = append([]connKind{{"own CloseWrite", func(c net.Conn) net.Conn { return c }}}, notEndingKinds...)

// If the remote server takes no more data while the client is still sending, the client gets every byte that the proxy
// has received or can still receive from the server, and then the end of the stream, if it takes them within the 30 s of
// TestServerFailure_sessionEndsAfter30Seconds. This also holds if the client sends everything first and reads only then,
// so the proxy goes on taking what the client sends and drops what the server does not take. It is the same after CONNECT
// and BIND, with GSSAPI, with the idle limit and without it, and for a connection to the server without a working
// CloseWrite.
// Reason: a server may answer and close before it has read the whole request, and a proxy must not lose an answer that
// arrives without it.
// Source: the owner.
//
// When the client has finished sending too and has got the answer, both connections are closed, and Handle returns.
// onError is not called if the server is gone, which means that the error of its connection is one of those that
// the documentation of Handle names for this.
// Reason: if the proxy closed while data of the client is unread, the system would reset the connection and throw away
// what the client does not have yet.
// Source: the owner.
func TestServerFailure_clientGetsWholeAnswer(t *testing.T) {
	t.Parallel()
	upload := pattern(1 << 20)

	variants := tunnels(false)
	for name, limit := range map[string]time.Duration{"GSSAPI, idle limit": 0, "GSSAPI, no idle limit": -1} {
		variants[name] = tunnel{command: connect, gss: true, idleTimeout: limit}
	}
	for tunnelName, o := range variants {
		// The answer is on its way through the proxy when the server closes. The proxy notices this only when it writes to
		// the server, but the first kind also fails when it is read.
		unexpectedEnd := connKind{"unexpected end", func(c net.Conn) net.Conn { return truncate(c) }}
		for _, kind := range append([]connKind{unexpectedEnd}, serverKinds...) {
			o := o
			o.server = kind.wrap
			o.run(t, "server answers and closes, "+kind.name+", "+tunnelName, func(t *testing.T, o tunnel) {
				s := o.open(t)
				answer := []byte("answer")
				expectAfter(t, 0, func() {
					require.NoError(t, sendAndClose(s.server, answer))
					require.NoError(t, sendAndEnd(s.client.(endingConn), upload), "the client cannot finish sending")
					expectStream(t, s.client, answer)
					s.expectFinished()
				})
			})
		}

		// Most of the answer comes after the failure.
		for _, kind := range serverKinds {
			o := o
			o.server = kind.wrap
			o.run(t, "server answers after the failure, "+kind.name+", "+tunnelName, func(t *testing.T, o tunnel) {
				s := o.open(t)
				answer, sent := pattern(1<<20), make(chan error, 1)
				stopReading(t, s.server)
				expectAfter(t, 0, func() {
					go func() { sent <- sendAndEnd(s.server, answer) }()
					require.NoError(t, sendAndEnd(s.client.(endingConn), upload), "the client cannot finish sending")
					expectStream(t, s.client, answer)
					require.NoError(t, <-sent, "send the answer")
					s.expectFinished()
				})
			})
		}
	}
}

// The promise of TestServerFailure_clientGetsWholeAnswer on real connections. Only they show the loss by a reset: the
// system throws away what the client has not got yet if the proxy closes while data of the client is unread or still
// arrives.
// Without an idle limit the kernel may relay the data.
func TestServerFailure_clientGetsWholeAnswerOverTCP(t *testing.T) {
	t.Parallel()
	upload := pattern(16 << 20) // more than fits into the buffers on the way

	for name, o := range tunnels(true) {
		// The server has read a part of the upload and refuses the rest.
		o.run(t, "answers and breaks, "+name, func(t *testing.T, o tunnel) {
			s := o.open(t)
			answer, sent := pattern(1<<14), make(chan error, 1) // the system of the server sends this at once
			go func() { sent <- sendAndEnd(s.client.(endingConn), upload) }()
			receive(t, s.server, 1<<16)
			_, err := s.server.Write(answer)
			require.NoError(t, err, "send the answer")
			require.NoError(t, s.server.Close()) // a reset, because the rest of the upload is unread

			require.NoError(t, <-sent, "the client cannot finish sending")
			expectStream(t, s.client, answer)
			s.expectFinished()
		})

		// The whole answer has left the proxy, but not its system, because the client does not read yet.
		o.run(t, "breaks after the end of the answer, "+name, func(t *testing.T, o tunnel) {
			passedOn := make(chan struct{})
			o.client = func(c net.Conn) io.ReadWriteCloser {
				return ending{c, func() error {
					defer close(passedOn)
					return c.(endingConn).CloseWrite()
				}}
			}
			s := o.open(t)
			answer := pattern(1 << 20)
			require.NoError(t, sendAndEnd(s.server, answer))
			select {
			case <-passedOn:
			case <-time.After(patience):
				t.Fatal("the proxy has not passed on the end of the answer")
			}
			reset(s.server.(*net.TCPConn))

			require.NoError(t, sendAndEnd(s.client.(endingConn), upload), "the client cannot finish sending")
			expectStream(t, s.client, answer)
			s.expectFinished()
		})
	}
}

// If the client does not finish or does not take the answer, the session ends 30 s after the connection to the remote
// server has failed for the first time: both connections are closed, and Handle returns. onError is not called if
// the server is gone, see TestServerFailure_clientGetsWholeAnswer. It makes no difference whether the client goes on
// sending, is silent or does not read. There is no option for the 30 s.
// Reason: a session without a server must not stay. 30 s is the length of the other default limits of this kind.
// Source: the owner.
func TestServerFailure_sessionEndsAfter30Seconds(t *testing.T) {
	t.Parallel()

	breaks := func(c net.Conn) net.Conn { return truncate(c) }
	same := func(c net.Conn) net.Conn { return c }

	tests := map[string]struct {
		server func(net.Conn) net.Conn
		fail   func(t *testing.T, s *openTunnel) // lets the server fail, and the client do what it does then
		later  func(t *testing.T, s *openTunnel) // runs 10 s before the end
	}{
		"client goes on sending": {server: same, fail: func(t *testing.T, s *openTunnel) {
			require.NoError(t, s.server.Close())
			expectStream(t, s.client, nil)
			sendUntilClosed(t, s.client)
		}},
		"client is silent": {server: breaks, fail: func(t *testing.T, s *openTunnel) {
			require.NoError(t, s.server.Close())
			expectStream(t, s.client, nil)
		}},
		"client does not read": {server: same, fail: func(t *testing.T, s *openTunnel) {
			stopReading(t, s.server)
			sendUntilClosed(t, s.server)
			s.send([]byte("upload")...)
		}},
		"client has finished and does not read": {server: same, fail: func(t *testing.T, s *openTunnel) {
			stopReading(t, s.server)
			sendUntilClosed(t, s.server)
			require.NoError(t, sendAndEnd(s.client.(endingConn), []byte("upload")))
		}},
		// Reading fails first, writing fails 20 s later.
		"second failure": {server: breaks, fail: func(t *testing.T, s *openTunnel) {
			require.NoError(t, s.server.Close())
			expectStream(t, s.client, nil)
		}, later: func(_ *testing.T, s *openTunnel) { s.send([]byte("upload")...) }},
	}
	for name, tt := range tests {
		for tunnelName, o := range tunnels(false) {
			o.server = tt.server
			o.run(t, name+", "+tunnelName, func(t *testing.T, o tunnel) {
				s := o.open(t)
				time.Sleep(time.Minute) // the time before the failure does not count
				failed := time.Now()
				tt.fail(t, s)
				if tt.later != nil {
					time.Sleep(serverFailureLimit - 10*time.Second)
					tt.later(t, s)
				}
				expectAfter(t, serverFailureLimit-time.Since(failed), s.expectFinished)
			})
		}
	}
}

// A client that takes the answer and finishes at the last moment of the 30 s still gets everything.
// Reason: the limit is 30 s and not less, see TestServerFailure_sessionEndsAfter30Seconds.
// Source: the owner.
func TestServerFailure_clientHas30Seconds(t *testing.T) {
	t.Parallel()

	for name, o := range tunnels(false) {
		o.run(t, name, func(t *testing.T, o tunnel) {
			s := o.open(t)
			answer, sent := pattern(1<<20), make(chan error, 1)
			stopReading(t, s.server)
			go func() {
				_, err := s.server.Write(answer)
				sent <- errors.Join(err, s.server.CloseWrite())
			}()
			s.send([]byte("upload")...)

			time.Sleep(serverFailureLimit - time.Nanosecond)
			s.send([]byte("upload")...)
			expectStream(t, s.client, answer)
			require.NoError(t, <-sent, "send the answer")
			expectAfter(t, 0, func() {
				require.NoError(t, s.client.(endingConn).CloseWrite())
				s.expectFinished()
			})
		})
	}
}

// If the connection to the client fails too, or has failed alone, both connections are closed at once, and Handle
// returns. What the connection to the remote server is makes no difference.
// Reason: nobody is left to get the answer.
// Source: chosen by the agents.
func TestServerFailure_clientFailureEndsSessionAtOnce(t *testing.T) {
	t.Parallel()

	tests := map[string]func(t *testing.T, client net.Conn){
		"reading fails": func(t *testing.T, client net.Conn) { require.NoError(t, client.(endingConn).CloseWrite()) },
		"writing fails": stopReading,
		"closed":        func(t *testing.T, client net.Conn) { require.NoError(t, client.Close()) },
	}

	for name, fail := range tests {
		for _, kind := range serverKinds {
			for tunnelName, o := range tunnels(false) {
				o.server = kind.wrap
				o.client = func(c net.Conn) io.ReadWriteCloser { return truncate(c) }

				o.run(t, name+", 10 s after the server, "+kind.name+", "+tunnelName, func(t *testing.T, o tunnel) {
					s := o.open(t)
					stopReading(t, s.server)
					sendUntilClosed(t, s.server)
					s.send([]byte("upload")...)
					time.Sleep(10 * time.Second)
					expectAfter(t, 0, func() {
						fail(t, s.client)
						s.expectReleased()
					})
				})
				o.run(t, name+", healthy server, "+kind.name+", "+tunnelName, func(t *testing.T, o tunnel) {
					s := o.open(t)
					sendUntilClosed(t, s.server)
					expectAfter(t, 0, func() {
						fail(t, s.client)
						s.expectReleased()
					})
				})
			}
		}
	}
}

// The end of the context stops the session also during the 30 s: both connections are closed, onError gets one error that
// matches ctx.Err(), and HandleContext returns.
// Reason: the limits of the user win.
// Source: chosen by the agents.
func TestServerFailure_endOfContextStopsSession(t *testing.T) {
	t.Parallel()

	for name, o := range tunnels(false) {
		o.run(t, name, func(t *testing.T, o tunnel) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			o.ctx = ctx
			s := o.open(t)
			require.NoError(t, s.server.Close())
			expectStream(t, s.client, nil)
			sendUntilClosed(t, s.client)
			time.Sleep(10 * time.Second)
			expectAfter(t, 0, func() {
				cancel()
				s.expectOneError(context.Canceled)
				s.expectReleased()
			})
		})
	}
}

// An IdleTimeout that is shorter than the 30 s ends the session also after the failure of the remote server: both
// connections are closed, onError gets one error that matches os.ErrDeadlineExceeded, and Handle returns. Bytes of the
// answer that the client gets keep the session, data of the client that is dropped does not.
// Reason: the limits of the user win. IdleTimeout says how long a session may relay no byte, and dropped data is not
// relayed.
// Source: chosen by the agents.
func TestServerFailure_idleTimeoutApplies(t *testing.T) {
	t.Parallel()
	const idle = 10 * time.Second

	for name, command := range relayCommands {
		tunnel{command: command, idleTimeout: idle}.run(t, name, func(t *testing.T, o tunnel) {
			s := o.open(t)
			stopReading(t, s.server)
			sendUntilClosed(t, s.client)
			time.Sleep(idle / 2)
			expectRelayed(t, s.server, s.client)
			expectAfter(t, idle, func() {
				s.expectOneError(os.ErrDeadlineExceeded)
				s.expectReleased()
			})
		})
	}
}

// The tests TestRelayFailure_* hold the promises about which failures reach onError while the session relays data, after
// CONNECT and BIND alike. When the session ends and what the two sides get is the matter of TestHalfClose_* and
// TestServerFailure_*.
// Source of all of them: issue #23. "The owner" and "chosen by the agents" in their comments refer to it.

// goneErrors are the errors by which a side is gone, in the forms that connections return.
var goneErrors = map[string]error{
	"unexpected end": io.ErrUnexpectedEOF,
	"closed pipe":    io.ErrClosedPipe,
	"closed":         &net.OpError{Op: "read", Net: "tcp", Err: net.ErrClosed},
	"reset":          systemError(syscall.ECONNRESET),
	"aborted":        systemError(syscall.ECONNABORTED),
	"broken pipe":    systemError(syscall.EPIPE),
	"not connected":  systemError(syscall.ENOTCONN),
	"timed out":      systemError(syscall.ETIMEDOUT),
}

// systemError is an error of the system as the package net returns it.
func systemError(code syscall.Errno) error {
	return &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", code)}
}

// realErrors are some of the errors by which a side is not gone.
var realErrors = map[string]error{
	"own deadline": &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded},
	"other error":  errors.New("failed by the test"),
}

// failingConn is the proxy's end of a connection in memory whose Read and Write fail with the errors of the test. Read
// does this instead of bringing the end of the stream, Write when the other end takes nothing more. Without an error
// of the test they work as always. They also fail so after the proxy has closed the connection.
type failingConn struct {
	*memoryConn
	readErr, writeErr error
}

func (c *failingConn) Read(p []byte) (int, error) {
	n, err := c.memoryConn.Read(p)
	if err != nil && c.readErr != nil {
		err = c.readErr
	}
	return n, err
}

func (c *failingConn) Write(p []byte) (int, error) {
	n, err := c.memoryConn.Write(p)
	if err != nil && c.writeErr != nil {
		err = c.writeErr
	}
	return n, err
}

// copyingConn is a failingConn to which io.Copy leaves the copying, as it does for *net.TCPConn. Its empty Write does
// not wait for the other end and fails only if the connection has failed, as that of *net.TCPConn.
type copyingConn struct{ *failingConn }

func (c copyingConn) ReadFrom(src io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{c}, src)
}

func (c copyingConn) Write(p []byte) (int, error) {
	if len(p) > 0 {
		return c.failingConn.Write(p)
	}
	if err := c.out.SetWriteDeadline(time.Time{}); err != nil { // the other end or this one is closed
		return 0, cmp.Or(c.writeErr, err)
	}
	return 0, nil
}

// relayFailure is a failure of one connection while the session relays data.
type relayFailure struct {
	client  bool // the connection to the client fails, otherwise the one to the remote side
	reading bool // reading from it fails, otherwise writing to it
	err     error
}

func (f relayFailure) String() string {
	side, operation := "remote side", "writing"
	if f.client {
		side = "client"
	}
	if f.reading {
		operation = "reading"
	}
	return side + ", " + operation
}

// failuresWith are the failures of both sides with the error.
func failuresWith(err error) []relayFailure {
	return []relayFailure{{true, true, err}, {true, false, err}, {false, true, err}, {false, false, err}}
}

// failing prepares a tunnel in memory for the failures. If copying is set, its connections are of the kind copyingConn.
func (o tunnel) failing(copying bool, failures ...relayFailure) tunnel {
	wrap := func(c net.Conn, client bool) endingConn {
		conn := &failingConn{memoryConn: c.(*memoryConn)}
		for _, f := range failures {
			switch {
			case f.client != client:
			case f.reading:
				conn.readErr = f.err
			default:
				conn.writeErr = f.err
			}
		}
		if copying {
			return copyingConn{conn}
		}
		return conn
	}
	o.client = func(c net.Conn) io.ReadWriteCloser { return wrap(c, true) }
	o.server = func(c net.Conn) net.Conn { return wrap(c, false) }
	return o
}

// happen lets the failure happen now.
func (f relayFailure) happen(s *openTunnel) {
	s.t.Helper()
	broken, other := s.ends(f.client)
	if f.reading {
		require.NoError(s.t, broken.CloseWrite())
		return
	}
	stopReading(s.t, broken)
	sendUntilClosed(s.t, other)
}

// lasts tells how long the session goes on after the failure if nobody does anything more.
func (f relayFailure) lasts() time.Duration {
	if f.client {
		return 0
	}
	return serverFailureLimit
}

// forEachFailingTunnel runs the test for each way to relay, and for connections that copy by themselves and that do not.
func forEachFailingTunnel(t *testing.T, name string, test func(t *testing.T, o tunnel), failures ...relayFailure) {
	t.Helper()
	for tunnelName, o := range tunnels(false) {
		for kind, copying := range map[string]bool{"": false, ", copying by itself": true} {
			o.failing(copying, failures...).run(t, name+", "+tunnelName+kind, test)
		}
	}
}

// If the client or the remote server is gone, onError is not called. It is gone if reading from its connection or writing
// to it fails with an error that matches io.ErrUnexpectedEOF, io.ErrClosedPipe, net.ErrClosed, ECONNRESET, ECONNABORTED,
// EPIPE, ENOTCONN or ETIMEDOUT.
// Reason: clients and servers leave every day, and nobody can act on it. It would flood the log of a proxy.
// Source: chosen by the agents.
func TestRelayFailure_goneSideIsNotReported(t *testing.T) {
	t.Parallel()

	for name, err := range goneErrors {
		for _, f := range failuresWith(err) {
			forEachFailingTunnel(t, f.String()+", "+name, func(t *testing.T, o tunnel) {
				s := o.open(t)
				f.happen(s)
				expectAfter(t, f.lasts(), s.expectFinished)
			}, f)
		}
	}
}

// If reading from the client or from the remote server, or writing to it, fails with any other error, onError is called
// exactly once, with an error that matches the failure, after both connections have been closed and before Handle returns.
// The session ends as always: at once after a failure of the client, at the latest 30 s after one of the server.
// Reason: the session was cut off, and the reason is one that the owner of the proxy can act on. After a failure of
// the server the client gets an ordinary end, so nobody else can tell that the answer was cut.
// Source: chosen by the agents for the client, the owner for the server.
func TestRelayFailure_isReportedOnce(t *testing.T) {
	t.Parallel()

	for name, err := range realErrors {
		for _, f := range failuresWith(err) {
			forEachFailingTunnel(t, f.String()+", "+name, func(t *testing.T, o tunnel) {
				s := o.open(t)
				f.happen(s)
				expectAfter(t, f.lasts(), func() { s.expectReported(err) })
			}, f)
		}
	}
}

// The same promise for a deadline that a connection sets itself for each Read or Write: a download whose client stops
// reading after 3 MB, a client or a server that is silent, a server that does not read. onError gets one error that
// matches os.ErrDeadlineExceeded.
// Reason: the program learns that its own deadline has cut the session.
// Source: as above.
func TestRelayFailure_deadlineOfConnectionIsReported(t *testing.T) {
	t.Parallel()
	const limit = time.Minute

	type args struct {
		client, server limitedConn // the limits, the connection is added later
	}
	tests := map[string]struct {
		args  args
		act   func(t *testing.T, s *openTunnel)
		after time.Duration
	}{
		"client stops reading": {args{client: limitedConn{write: limit}}, func(t *testing.T, s *openTunnel) {
			download, sent := pattern(4<<20), make(chan struct{})
			go func() {
				defer close(sent)
				_, _ = s.server.Write(download) // fails when the session is over
			}()
			t.Cleanup(func() { <-sent })
			expectSame(t, receive(t, s.client, 3<<20), download[:3<<20])
		}, limit},
		"client is silent": {args{client: limitedConn{read: limit}}, func(*testing.T, *openTunnel) {}, limit},
		"server is silent": {
			args{server: limitedConn{read: limit}}, func(*testing.T, *openTunnel) {}, limit + serverFailureLimit,
		},
		"server does not read": {args{server: limitedConn{write: limit}}, func(t *testing.T, s *openTunnel) {
			sendUntilClosed(t, s.client)
		}, limit + serverFailureLimit},
	}

	for name, tt := range tests {
		for tunnelName, o := range tunnels(false) {
			o.client = func(c net.Conn) io.ReadWriteCloser { return tt.args.client.on(c) }
			o.server = func(c net.Conn) net.Conn { return tt.args.server.on(c) }
			o.run(t, name+", "+tunnelName, func(t *testing.T, o tunnel) {
				s := o.open(t)
				tt.act(t, s)
				expectAfter(t, tt.after, func() { s.expectReported(os.ErrDeadlineExceeded) })
			})
		}
	}
}

// limitedConn is a connection in memory that sets a deadline for each Read and Write. 0 means none.
type limitedConn struct {
	*memoryConn
	read, write time.Duration
}

func (c limitedConn) on(conn net.Conn) limitedConn {
	c.memoryConn = conn.(*memoryConn)
	return c
}

func (c limitedConn) Read(p []byte) (int, error) {
	if c.read > 0 {
		_ = c.SetReadDeadline(time.Now().Add(c.read))
	}
	return c.memoryConn.Read(p)
}

func (c limitedConn) Write(p []byte) (int, error) {
	if c.write > 0 {
		_ = c.SetWriteDeadline(time.Now().Add(c.write))
	}
	return c.memoryConn.Write(p)
}

// The same promise for a message of a GSSAPI client that is no valid message of RFC 1961 with data: the session ends at
// once, and onError gets one error that names what is wrong.
// Reason: as above, the client is there, but it cannot be understood.
// Source: chosen by the agents.
func TestRelayFailure_invalidGSSAPIMessageIsReported(t *testing.T) {
	t.Parallel()
	otherVersion := gssMessage(gssEncapsulation, mask([]byte("data")))
	otherVersion[0] = subnVersion + 1

	tests := map[string]struct {
		message []byte
		want    error
	}{
		"other version": {otherVersion, errInvalidSubnVersion},
		"other type":    {gssMessage(gssAuthentication, mask([]byte("data"))), errInvalidMessageType},
	}

	for name, tt := range tests {
		for tunnelName, o := range tunnels(false) {
			o.gss = true
			o.run(t, name+", "+tunnelName, func(t *testing.T, o tunnel) {
				s := o.open(t)
				expectRelayed(t, s.client, s.server)
				expectAfter(t, 0, func() {
					_, err := s.client.(*gssClient).Conn.Write(tt.message)
					require.NoError(t, err, "client write")
					s.expectReported(tt.want)
				})
			})
		}
	}
}

// Before a failure of the remote server is reported, the client gets everything that has arrived from the server, and
// then the end of the stream. The session ends when the client has finished too, or at once if the connection of
// the client has no working CloseWrite. Then onError gets the failure.
// Reason: the report changes nothing about what the client gets.
// Source: the owner.
func TestRelayFailure_ofServerIsReportedAfterAnswer(t *testing.T) {
	t.Parallel()
	failure := relayFailure{reading: true, err: realErrors["other error"]}

	for name, o := range tunnels(false) {
		o = o.failing(false, failure)
		o.run(t, name+", client finishes", func(t *testing.T, o tunnel) {
			s := o.open(t)
			answer := pattern(1 << 20)
			passOn(t, s.server, s.client.(endingConn), answer)
			time.Sleep(10 * time.Second)
			require.False(t, isClosed(s.done), "the session has ended before the client has finished")
			expectAfter(t, 0, func() {
				require.NoError(t, s.client.(endingConn).CloseWrite())
				s.expectReported(failure.err)
			})
		})
		for _, kind := range notEndingKinds {
			o := o
			o.client = func(c net.Conn) io.ReadWriteCloser { return kind.wrap(c) }
			o.run(t, name+", client has "+kind.name, func(t *testing.T, o tunnel) {
				s := o.open(t)
				expectAfter(t, 0, func() {
					passOn(t, s.server, s.client.(endingConn), pattern(1<<20))
					s.expectReported(failure.err)
				})
			})
		}
	}
}

// If there are several failures in one session, on one side or on both, onError gets only the first one by which a side
// is not gone. A failure by which a side is gone hides no later one.
// Reason: a session has one outcome, and the first real failure is its cause.
// Source: chosen by the agents.
func TestRelayFailure_firstOneIsReported(t *testing.T) {
	t.Parallel()
	first, second := errors.New("first failure"), errors.New("second failure")
	gone := io.ErrUnexpectedEOF

	tests := make(map[string]struct {
		failures []relayFailure
		want     error
	})
	for errorsName, e := range map[string]struct{ first, second, want error }{
		"two real ones":       {first, second, first},
		"real one, then gone": {first, gone, first},
		"gone, then real one": {gone, second, second},
	} {
		for name, failures := range map[string][]relayFailure{
			"server reading, client reading": {{false, true, e.first}, {true, true, e.second}},
			"server writing, client reading": {{false, false, e.first}, {true, true, e.second}},
			"server writing, client writing": {{false, false, e.first}, {true, false, e.second}},
			"server reading, server writing": {{false, true, e.first}, {false, false, e.second}},
			"server writing, server reading": {{false, false, e.first}, {false, true, e.second}},
		} {
			tests[errorsName+", "+name] = struct {
				failures []relayFailure
				want     error
			}{failures, e.want}
		}
	}

	for name, tt := range tests {
		for _, pause := range []time.Duration{10 * time.Second, serverFailureLimit - time.Nanosecond} {
			forEachFailingTunnel(t, name+" after "+pause.String(), func(t *testing.T, o tunnel) {
				s := o.open(t)
				tt.failures[0].happen(s)
				time.Sleep(pause)
				rest := serverFailureLimit - pause // the limit begins with the first failure
				if tt.failures[1].client {
					rest = 0
				}
				tt.failures[1].happen(s)
				expectAfter(t, rest, func() { s.expectReported(tt.want) })
			}, tt.failures...)
		}
	}
}

// sessionStops are the two ways in which a session is ended from outside after the time: the end of the context or
// IdleTimeout.
var sessionStops = map[string]struct {
	prepare func(t *testing.T, o tunnel, after time.Duration) tunnel
	want    error
}{
	"context": {func(t *testing.T, o tunnel, after time.Duration) tunnel {
		ctx, cancel := context.WithTimeout(t.Context(), after)
		t.Cleanup(cancel)
		o.ctx = ctx
		return o
	}, context.DeadlineExceeded},
	"IdleTimeout": {func(_ *testing.T, o tunnel, after time.Duration) tunnel {
		o.idleTimeout = after
		return o
	}, os.ErrDeadlineExceeded},
}

// If the client side fails at the very moment when the context ends or IdleTimeout expires, onError is called exactly
// once, with one of the two errors.
// Reason: the two cannot be put in order, but a session has one outcome.
// Source: chosen by the agents.
func TestRelayFailure_atEndOfSessionIsOneError(t *testing.T) {
	t.Parallel()
	const after = 10 * time.Second
	const repeat = 50 // what happens at the same moment has no fixed order
	failure := errors.New("failed by the test")

	for stopName, stop := range sessionStops {
		for relayName, command := range relayCommands {
			for _, f := range failuresWith(failure)[:2] { // those of the client
				t.Run(stopName+", "+relayName+", "+f.String(), func(t *testing.T) {
					t.Parallel()
					for range repeat {
						synctest.Test(t, func(t *testing.T) {
							s := stop.prepare(t, tunnel{command: command}.failing(false, f), after).open(t)
							if !f.reading {
								stopReading(t, s.client) // nothing fails before there is data to write
							}
							go func() {
								time.Sleep(after)
								if f.reading {
									_ = s.client.(endingConn).CloseWrite()
								} else {
									_, _ = s.server.Write([]byte("data")) // fails if the session is over
								}
							}()
							expectAfter(t, after, func() {
								errs := s.expectReleased()
								require.Len(t, errs, 1, "calls of onError")
								require.True(t, errors.Is(errs[0], failure) || errors.Is(errs[0], stop.want),
									"onError got %q", errs[0])
							})
						})
					}
				})
			}
		}
	}
}

// If the remote server has failed and the context or IdleTimeout ends the session within the 30 s after it, onError gets
// only the error of the context or the limit and not the failure.
// Reason: the limits of the user win, and a session has one outcome.
// Source: chosen by the agents.
func TestRelayFailure_endOfSessionReplacesFailureOfServer(t *testing.T) {
	t.Parallel()
	const after = 20 * time.Second
	failure := errors.New("failed by the test")

	for stopName, stop := range sessionStops {
		for relayName, command := range relayCommands {
			for _, f := range failuresWith(failure)[2:] { // those of the server
				tunnel{command: command}.run(t, stopName+", "+relayName+", "+f.String(), func(t *testing.T, o tunnel) {
					s := stop.prepare(t, o.failing(false, f), after).open(t)
					f.happen(s)
					expectAfter(t, after, func() {
						s.expectReported(stop.want)
						require.NotErrorIs(t, s.expectReturn()[0], failure)
					})
				})
			}
		}
	}
}
