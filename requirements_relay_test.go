package proxyme

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// startProxy runs a SOCKS5 proxy on a local TCP port and returns its address.
func startProxy(t *testing.T, opts Options) string {
	t.Helper()

	socks5, err := New(opts)
	if err != nil {
		t.Fatalf("new: %v", err)
	}

	ls, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })

	go func() {
		for {
			conn, err := ls.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				socks5.Handle(conn, nil)
			}()
		}
	}()

	return ls.Addr().String()
}

// dialThroughProxy connects to target by the CONNECT command without authentication.
func dialThroughProxy(t *testing.T, proxy string, target *net.TCPAddr) *net.TCPConn {
	t.Helper()

	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	exchange := func(request []byte, replySize int) []byte {
		if _, err := conn.Write(request); err != nil {
			t.Fatalf("write to proxy: %v", err)
		}
		reply := make([]byte, replySize)
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatalf("read from proxy: %v", err)
		}
		return reply
	}

	exchange([]byte{protoVersion, 1, uint8(typeNoAuth)}, 2)

	request := []byte{protoVersion, uint8(connect), 0, uint8(ipv4)}
	request = append(request, target.IP.To4()...)
	request = append(request, byte(target.Port>>8), byte(target.Port))
	if reply := exchange(request, 10); reply[1] != uint8(succeeded) {
		t.Fatalf("connect status: %d", reply[1])
	}

	return conn.(*net.TCPConn)
}

// A client may close its connection right after sending. Everything it has sent
// must reach the remote server, even if the server reads slower than the client writes.
func TestConnect_deliversAllDataAfterClientClose(t *testing.T) {
	const total = 16 << 20

	ls, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ls.Close()

	type result struct {
		n   int64
		err error
	}
	received := make(chan result, 1)

	go func() {
		conn, err := ls.Accept()
		if err != nil {
			received <- result{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

		time.Sleep(300 * time.Millisecond) // let the buffers fill up
		n, err := io.Copy(io.Discard, conn)
		received <- result{n, err}
	}()

	proxy := startProxy(t, Options{AllowNoAuth: true})
	client := dialThroughProxy(t, proxy, ls.Addr().(*net.TCPAddr))

	if _, err := client.Write(make([]byte, total)); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("client close: %v", err)
	}

	got := <-received
	if got.err != nil || got.n != total {
		t.Fatalf("remote received %d of %d bytes, err: %v", got.n, total, got.err)
	}
}

// The tests TestHalfClose_* hold the promises about a side, the client or the remote server, that ends its sending
// direction while the session relays data: it has nothing more to send (a TCP FIN), but it can still read.
// Source of all of them: issue #7. "Follows" and "chosen by the agents" in their comments refer to it.

// forEachFirst runs the test for the client and for the remote server as the side that finishes sending first.
func forEachFirst(t *testing.T, test func(t *testing.T, clientFirst bool)) {
	t.Helper()
	t.Run("client first", func(t *testing.T) { test(t, true) })
	t.Run("remote server first", func(t *testing.T) { test(t, false) })
}

// endFirst lets the first side finish sending and checks that the second one learns it.
func endFirst(t *testing.T, first, second *net.TCPConn) {
	t.Helper()
	if err := first.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	expectStream(t, second, nil)
}

// A client that has finished sending still gets the whole answer, with the default options and the default connect.
// Reason: protocols that mark the end of a request by the end of the stream lose the answer otherwise.
// Source: follows.
func TestHalfClose_clientGetsAnswerAfterEndOfRequest(t *testing.T) {
	socks5, err := New(Options{AllowNoAuth: true})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	s := startSession(t, socks5.Handle, clientKinds[0].wrap)
	s.greet()
	server := s.relay(connect).(*net.TCPConn)

	if err := sendAndEnd(s.client.(*net.TCPConn), []byte("request")); err != nil {
		t.Fatalf("send the request: %v", err)
	}
	expectStream(t, server, []byte("request"))
	time.Sleep(300 * time.Millisecond) // the server computes its answer

	answer := pattern(1 << 20)
	sent := make(chan error, 1)
	go func() {
		_ = server.SetWriteDeadline(time.Now().Add(patience))
		_, err := server.Write(answer)
		sent <- errors.Join(err, server.Close())
	}()
	expectStream(t, s.client, answer)
	if err := <-sent; err != nil {
		t.Errorf("send the answer: %v", err)
	}
	if errs := s.expectReturn(); len(errs) > 0 {
		t.Errorf("onError got %q, want no call", errs)
	}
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
	test := func(t *testing.T, r relaying, clientFirst bool) {
		t.Parallel()
		s := r.start(t)
		first, second := s.ends(clientFirst)
		early, late := []byte("request"), pattern(1<<20)

		if err := sendAndEnd(first, early); err != nil {
			t.Fatalf("send first: %v", err)
		}
		expectStream(t, second, early)
		time.Sleep(shortLimit)

		sent := make(chan error, 1)
		go func() { sent <- sendAndEnd(second, late) }()
		expectStream(t, first, late)
		if err := <-sent; err != nil {
			t.Errorf("send second: %v", err)
		}
		s.expectNormalEnd()
	}

	forEachRelaying(t, func(t *testing.T, r relaying) {
		for _, passes := range endingKinds {
			for _, from := range clientKinds {
				t.Run("from client, "+from.name+", to "+passes.name, func(t *testing.T) {
					r := r
					r.client, r.server = from.wrap, passes.wrap
					test(t, r, true)
				})
			}
			for _, from := range append(endingKinds[:1:1], notEndingKinds...) {
				t.Run("from remote server, "+from.name+", to "+passes.name, func(t *testing.T) {
					r := r
					r.client = func(c net.Conn) io.ReadWriteCloser { return passes.wrap(c) }
					r.server = from.wrap
					test(t, r, false)
				})
			}
		}
	})
}

// If both sides finish sending while much data is on its way in both directions, all of it is delivered first.
// Then both connections are closed, Handle returns, and onError is not called.
// Reason: it is the normal end of a session, whichever side finishes first.
// Source: follows.
func TestHalfClose_bothSidesAtTheSameTime(t *testing.T) {
	forEachRelaying(t, func(t *testing.T, r relaying) {
		s := r.start(t)
		client, server := s.ends(true)
		upload, download := pattern(8<<20), pattern(6<<20)

		sent := make(chan error, 2)
		go func() { sent <- sendAndEnd(client, upload) }()
		go func() { sent <- sendAndEnd(server, download) }()
		time.Sleep(shortLimit) // let the buffers fill up

		received := make(chan error, 1)
		go func() {
			_ = server.SetReadDeadline(time.Now().Add(patience))
			got, err := io.ReadAll(server)
			if err == nil && !bytes.Equal(got, upload) {
				err = errors.New("the data differs")
			}
			received <- err
		}()
		expectStream(t, client, download)
		if err := <-received; err != nil {
			t.Errorf("the remote server did not get the upload: %v", err)
		}
		for range 2 {
			if err := <-sent; err != nil {
				t.Errorf("send: %v", err)
			}
		}
		s.expectNormalEnd()
	})
}

// If relaying fails in one direction, which is anything but the end of the stream, the session ends without waiting
// for the other direction or for IdleTimeout: both connections are closed, and Handle returns. This also holds if one
// side has finished sending before.
// Reason: the broken connection cannot be used in the other direction either, and a session without a client
// must not stay.
// Source: chosen by the agents.
func TestHalfClose_failureEndsSession(t *testing.T) {
	// The side that fails is called broken, the other one only waits.
	tests := []struct {
		name     string
		truncate bool // the proxy sees the end of the broken side as a failure
		act      func(t *testing.T, broken, other *net.TCPConn)
	}{
		{name: "reset", act: func(_ *testing.T, broken, _ *net.TCPConn) { reset(broken) }},
		{name: "reset after the other side has finished", act: func(t *testing.T, broken, other *net.TCPConn) {
			endFirst(t, other, broken)
			reset(broken)
		}},
		{name: "unexpected end", truncate: true, act: func(_ *testing.T, broken, _ *net.TCPConn) {
			_ = broken.CloseWrite()
		}},
		{name: "closed while the other side sends", act: func(t *testing.T, broken, other *net.TCPConn) {
			_ = broken.Close()
			expectStream(t, other, nil)
			_ = other.SetWriteDeadline(time.Now().Add(patience))
			for {
				if _, err := other.Write([]byte("data")); err != nil {
					if errors.Is(err, os.ErrDeadlineExceeded) {
						t.Error("the proxy still holds the connection of the other side")
					}
					return
				}
				time.Sleep(time.Millisecond)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for name, clientBroken := range map[string]bool{"client": true, "remote server": false} {
				t.Run(name, func(t *testing.T) {
					forEachRelaying(t, func(t *testing.T, r relaying) {
						if tt.truncate && clientBroken {
							r.client = func(c net.Conn) io.ReadWriteCloser { return truncate(c) }
						}
						if tt.truncate && !clientBroken {
							r.server = func(c net.Conn) net.Conn { return truncate(c) }
						}
						s := r.start(t)
						expectRelayed(t, s.client, s.server)
						expectRelayed(t, s.server, s.client)

						broken, other := s.ends(clientBroken)
						tt.act(t, broken, other)
						s.expectHeldClosed()
					})
				})
			}
		})
	}
}

// One side ends its sending direction, but the connection to the other side cannot end only its sending direction:
// it has no method CloseWrite() error, or the method returns an error. Then the other side gets every byte sent
// so far, both connections are closed, and Handle returns. onError is not called.
// Reason: closing is the only way left to tell the other side about the end. Without it, a download that ends with
// the connection would hang until IdleTimeout.
// Source: chosen by the agents.
func TestHalfClose_closesConnectionThatCannotPassEndOn(t *testing.T) {
	test := func(t *testing.T, r relaying, clientFirst bool) {
		t.Parallel()
		s := r.start(t)
		first, second := s.ends(clientFirst)
		data := pattern(1 << 20)

		sent := make(chan error, 1)
		go func() { sent <- sendAndEnd(first, data) }()
		time.Sleep(shortLimit / 4)
		expectStream(t, second, data)
		if err := <-sent; err != nil {
			t.Errorf("send: %v", err)
		}
		s.expectNormalEnd() // although the second side has not finished
	}

	forEachRelaying(t, func(t *testing.T, r relaying) {
		for _, kind := range notEndingKinds {
			t.Run("to remote server, "+kind.name, func(t *testing.T) {
				r := r
				r.server = kind.wrap
				test(t, r, true)
			})
			t.Run("to client, "+kind.name, func(t *testing.T) {
				r := r
				r.client = func(c net.Conn) io.ReadWriteCloser { return kind.wrap(c) }
				test(t, r, false)
			})
		}
		t.Run("to client, not a net.Conn", func(t *testing.T) {
			r := r
			r.client = func(c net.Conn) io.ReadWriteCloser { return struct{ io.ReadWriteCloser }{c} }
			test(t, r, false)
		})
	})
}

// After one side has finished sending, IdleTimeout stays the only limit. Bytes that pass in the remaining direction
// keep the session. When none has passed for IdleTimeout, both connections are closed, onError gets one error that
// matches os.ErrDeadlineExceeded, and Handle returns.
// Reason: such a session must not stay forever, and IdleTimeout already says how long a silent session may stay.
// Source: follows. That there is no separate, shorter limit was chosen by the agents, because it would cut off
// a server that computes its answer for a long time.
func TestHalfClose_idleTimeoutApplies(t *testing.T) {
	const limit = 400 * time.Millisecond

	for name, command := range map[string]commandType{"CONNECT": connect, "BIND": bind} {
		t.Run(name, func(t *testing.T) {
			forEachFirst(t, func(t *testing.T, clientFirst bool) {
				t.Parallel()
				s := relaying{command: command, opts: Options{IdleTimeout: limit}}.start(t)
				first, second := s.ends(clientFirst)
				endFirst(t, first, second)

				var last time.Time // not later than the last byte
				for start := time.Now(); time.Since(start) < 3*limit; time.Sleep(limit / 8) {
					last = time.Now()
					expectRelayed(t, second, first)
				}

				s.expectOneError(os.ErrDeadlineExceeded)
				if passed := time.Since(last); passed < limit {
					t.Errorf("ended %v after the last byte, before the limit of %v", passed, limit)
				}
				s.expectHeldClosed()
			})
		})
	}
}

// The end of a direction does not count as a byte: IdleTimeout runs on from the last byte before it.
// Reason: the limit says how long a session may relay no byte.
// Source: follows.
func TestHalfClose_endDoesNotExtendIdleTimeout(t *testing.T) {
	const limit = 1500 * time.Millisecond

	forEachFirst(t, func(t *testing.T, clientFirst bool) {
		t.Parallel()
		s := relaying{command: connect, opts: Options{IdleTimeout: limit}}.start(t)
		first, second := s.ends(clientFirst)
		expectRelayed(t, first, second)
		last := time.Now() // not earlier than the last byte

		time.Sleep(limit * 2 / 3)
		endFirst(t, first, second)
		s.expectOneError(os.ErrDeadlineExceeded)
		// Counted from the end of the direction, it would be at least 5/3 of the limit.
		if passed := time.Since(last); passed > limit*4/3 {
			t.Errorf("ended %v after the last byte, the limit is %v", passed, limit)
		}
	})
}

// When the context of HandleContext ends after one side has finished sending, both connections are closed, onError
// is called once with an error that matches ctx.Err(), and HandleContext returns.
// Reason: the program must be able to stop a session in whatever phase it is.
// Source: follows.
func TestHalfClose_endOfContextStopsSession(t *testing.T) {
	forEachFirst(t, func(t *testing.T, clientFirst bool) {
		forEachRelaying(t, func(t *testing.T, r relaying) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.ctx = ctx
			s := r.start(t)
			first, second := s.ends(clientFirst)
			endFirst(t, first, second)
			expectRelayed(t, second, first)
			cancel()

			s.expectOneError(context.Canceled)
			s.expectHeldClosed()
			expectClosed(t, "side that has finished sending", first)
		})
	})
}

// startGSS brings a session with GSSAPI authentication to relaying after CONNECT.
func (r relaying) startGSS(t *testing.T) *relayed {
	t.Helper()
	r.opts.GSSAPI = func() (GSSAPI, error) { return maskGSSAPI{}, nil }
	s := r.open(t)
	s.greetGSS()

	ls := listenLocal(t)
	s.sendGSSCommand(commandTo(connect, ls.Addr().(*net.TCPAddr)))
	if reply := s.receiveGSS(gssEncapsulation, 10); reply[1] != uint8(succeeded) {
		t.Fatalf("reply to the command: %v", reply)
	}
	s.server = accept(t, ls).(*net.TCPConn)
	return s
}

// The promises about the end of one direction also hold for a client that has authenticated by GSSAPI: the other
// direction goes on if the connection beneath has a method CloseWrite() error that succeeds, otherwise the session
// ends with the connection.
// Reason: the GSSAPI wrapper is a detail of the library and must not take the ability away.
// Source: chosen by the agents.
func TestHalfClose_GSSAPI(t *testing.T) {
	for name, limit := range map[string]time.Duration{"idle limit": 0, "no idle limit": -1} {
		r := relaying{opts: Options{IdleTimeout: limit}}

		t.Run(name+", client first", func(t *testing.T) {
			s := r.startGSS(t)
			if err := sendAndEnd(s.client.(*net.TCPConn), gssMessage(gssEncapsulation, mask([]byte("request")))); err != nil {
				t.Fatalf("send the request: %v", err)
			}
			expectStream(t, s.server, []byte("request"))
			time.Sleep(shortLimit)

			answer, sent := pattern(1<<20), make(chan error, 1)
			go func() { sent <- sendAndEnd(s.server, answer) }()
			expectStream(t, &gssClient{Conn: s.client}, answer)
			if err := <-sent; err != nil {
				t.Errorf("send the answer: %v", err)
			}
			s.expectNormalEnd()
		})

		for _, kind := range endingKinds {
			t.Run(name+", remote server first, client "+kind.name, func(t *testing.T) {
				r := r
				r.client = func(c net.Conn) io.ReadWriteCloser { return kind.wrap(c) }
				s := r.startGSS(t)
				endFirst(t, s.server, s.client.(*net.TCPConn))
				time.Sleep(shortLimit)

				for _, part := range []string{"up", "load"} {
					s.send(gssMessage(gssEncapsulation, mask([]byte(part)))...)
				}
				if err := s.client.(*net.TCPConn).CloseWrite(); err != nil {
					t.Fatalf("close write: %v", err)
				}
				expectStream(t, s.server, []byte("upload"))
				s.expectNormalEnd()
			})
		}

		for _, kind := range notEndingKinds {
			t.Run(name+", remote server first, client "+kind.name, func(t *testing.T) {
				r := r
				r.client = func(c net.Conn) io.ReadWriteCloser { return kind.wrap(c) }
				s := r.startGSS(t)
				endFirst(t, s.server, s.client.(*net.TCPConn))
				s.expectNormalEnd() // although the client has not finished
			})
		}
	}
}
