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

// The tests of this file hold the promises about a side, the client or the remote server, that ends its sending
// direction while the session relays data: it has nothing more to send (a TCP FIN), but it can still read.
// Source of all of them: issue #7. "Follows" and "chosen by the agents" in the comments refer to it.

// ending is a connection that ends its sending direction by the given function.
type ending struct {
	net.Conn
	closeWrite func() error
}

func (c ending) CloseWrite() error { return c.closeWrite() }

type connKind struct {
	name string
	wrap func(net.Conn) net.Conn
}

var (
	// endingKinds are connections that can end only their sending direction.
	endingKinds = []connKind{
		{"*net.TCPConn", func(c net.Conn) net.Conn { return c }},
		{"own CloseWrite", func(c net.Conn) net.Conn { return ending{c, c.(*net.TCPConn).CloseWrite} }},
	}
	// notEndingKinds are connections that cannot do it.
	notEndingKinds = []connKind{
		{"no CloseWrite", func(c net.Conn) net.Conn { return struct{ net.Conn }{c} }},
		{"failing CloseWrite", func(c net.Conn) net.Conn {
			return ending{c, func() error { return errors.New("refused by the test") }}
		}},
	}
)

// relaying describes a session that relays data. The zero values are the defaults.
type relaying struct {
	command commandType
	ctx     context.Context
	opts    Options
	client  func(net.Conn) io.ReadWriteCloser // wraps the connection to the client
	server  func(net.Conn) net.Conn           // wraps the connection to the remote server
}

// relayed is a session with the remote end and the two connections that the proxy holds.
type relayed struct {
	*session
	server *net.TCPConn
	held   struct{ client, server net.Conn } // to be read after the return of Handle
}

// wrapListener passes every accepted connection through wrap.
type wrapListener struct {
	net.Listener
	wrap func(net.Conn) net.Conn
}

func (l wrapListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.wrap(conn), nil
}

// open starts the session, nothing has been sent yet.
func (r relaying) open(t *testing.T) *relayed {
	t.Helper()
	res := &relayed{}

	holdServer := func(conn net.Conn) net.Conn {
		res.held.server = conn
		if r.server != nil {
			return r.server(conn)
		}
		return conn
	}
	r.opts.Connect = func(_ int, addr []byte, port int) (net.Conn, error) {
		conn, err := net.DialTCP("tcp", nil, &net.TCPAddr{IP: addr, Port: port})
		if err != nil {
			return nil, err
		}
		return holdServer(conn), nil
	}
	r.opts.Listen = func() (net.Listener, error) {
		ls, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		return wrapListener{ls, holdServer}, nil
	}

	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	res.session = startSession(t, with(ctx, newSOCKS5(t, r.opts)), func(conn net.Conn) io.ReadWriteCloser {
		res.held.client = conn
		if r.client != nil {
			return r.client(conn)
		}
		return conn
	})
	return res
}

// start brings the session to relaying.
func (r relaying) start(t *testing.T) *relayed {
	t.Helper()
	res := r.open(t)
	res.greet()
	res.server = res.relay(r.command).(*net.TCPConn)
	return res
}

// ends returns the end that finishes sending and the other one.
func (r *relayed) ends(clientFirst bool) (first, second *net.TCPConn) {
	if clientFirst {
		return r.client.(*net.TCPConn), r.server
	}
	return r.server, r.client.(*net.TCPConn)
}

// expectHeldClosed checks that Handle has returned and that the proxy has closed both connections.
func (r *relayed) expectHeldClosed() []error {
	r.t.Helper()
	errs := r.expectReturn()
	for name, conn := range map[string]net.Conn{"client": r.held.client, "remote server": r.held.server} {
		if err := conn.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
			r.t.Errorf("the connection to the %s is still open after the return", name)
		}
	}
	return errs
}

// expectNormalEnd is expectHeldClosed for a session that has not failed.
func (r *relayed) expectNormalEnd() {
	r.t.Helper()
	if errs := r.expectHeldClosed(); len(errs) > 0 {
		r.t.Errorf("onError got %q, want no call", errs)
	}
}

// forEachRelaying runs the test in parallel after CONNECT and BIND, with the idle limit and without it.
// Without it the library may relay TCP connections in another way.
func forEachRelaying(t *testing.T, test func(t *testing.T, r relaying)) {
	t.Helper()
	for commandName, command := range map[string]commandType{"CONNECT": connect, "BIND": bind} {
		for limitName, limit := range map[string]time.Duration{"idle limit": 0, "no idle limit": -1} {
			t.Run(commandName+", "+limitName, func(t *testing.T) {
				t.Parallel()
				test(t, relaying{command: command, opts: Options{IdleTimeout: limit}})
			})
		}
	}
}

// forEachFirst runs the test for the client and for the remote server as the side that finishes sending first.
func forEachFirst(t *testing.T, test func(t *testing.T, clientFirst bool)) {
	t.Helper()
	t.Run("client first", func(t *testing.T) { test(t, true) })
	t.Run("remote server first", func(t *testing.T) { test(t, false) })
}

// pattern returns data in which a lost, doubled or moved portion is visible.
func pattern(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i % 251)
	}
	return data
}

// endingConn is a connection that can end its sending direction.
type endingConn interface {
	net.Conn
	CloseWrite() error
}

// sendAndEnd sends data and ends the sending direction. It may run in its own goroutine.
func sendAndEnd(conn endingConn, data []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(patience))
	if _, err := conn.Write(data); err != nil {
		return err
	}
	return conn.CloseWrite()
}

// expectStream checks that conn gets exactly want and then the end of the stream.
func expectStream(t *testing.T, conn net.Conn, want []byte) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(patience))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("got %d of %d bytes and then %v, want the end of the stream", len(got), len(want), err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes that differ from the %d sent ones", len(got), len(want))
	}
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

// truncated reports the end of the stream as a failure, as tls.Conn does without a closing message.
type truncated struct{ ending }

func truncate(c net.Conn) truncated { return truncated{ending{c, c.(*net.TCPConn).CloseWrite}} }

func (c truncated) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF { //nolint
		err = io.ErrUnexpectedEOF
	}
	return n, err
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

// reset breaks the connection, the peer gets no end of the stream.
func reset(conn *net.TCPConn) {
	_ = conn.SetLinger(0)
	_ = conn.Close()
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

// maskGSSAPI accepts every client and protects data by a mask, so data that bypasses it is visible.
type maskGSSAPI struct{}

func (maskGSSAPI) AcceptContext([]byte) (bool, []byte, error)      { return true, []byte("accepted"), nil }
func (maskGSSAPI) AcceptProtectionLevel(level byte) (byte, error)  { return level, nil }
func (maskGSSAPI) Encode(data []byte) (output []byte, err error)   { return mask(data), nil }
func (maskGSSAPI) Decode(token []byte) (payload []byte, err error) { return mask(token), nil }

func mask(data []byte) []byte {
	res := make([]byte, len(data))
	for i, b := range data {
		res[i] = b ^ 0x55
	}
	return res
}

func gssMessage(messageType uint8, token []byte) []byte {
	return append([]byte{subnVersion, messageType, byte(len(token) >> 8), byte(len(token))}, token...)
}

// receiveGSS reads messages from the client's end until they have brought size bytes of data.
func (s *session) receiveGSS(messageType uint8, size int) []byte {
	s.t.Helper()
	var data []byte
	for len(data) < size {
		head := s.receive(4)
		if head[0] != subnVersion || head[1] != messageType {
			s.t.Fatalf("head of a GSSAPI message: %v", head)
		}
		data = append(data, mask(s.receive(int(head[2])<<8|int(head[3])))...)
	}
	return data
}

// greetGSS authenticates the client by GSSAPI.
func (s *session) greetGSS() {
	s.t.Helper()
	s.send(protoVersion, 1, uint8(typeGSSAPI))
	if got := s.receive(2); !bytes.Equal(got, []byte{protoVersion, uint8(typeGSSAPI)}) {
		s.t.Fatalf("reply to the greeting: %v", got)
	}
	s.send(gssMessage(gssAuthentication, []byte("token"))...)
	s.receiveGSS(gssAuthentication, 1)
	s.send(gssMessage(gssProtection, mask([]byte{1}))...)
	s.receiveGSS(gssProtection, 1)
}

// sendGSSCommand sends a command with an IPv4 address after greetGSS. Each field gets a message of its own:
// how fields may be split is not the subject of the tests that use it.
func (s *session) sendGSSCommand(command []byte) {
	s.t.Helper()
	for _, field := range [][]byte{command[:1], command[1:2], command[2:3], command[3:4], command[4:8], command[8:]} {
		s.send(gssMessage(gssEncapsulation, mask(field))...)
	}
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

			if err := sendAndEnd(s.server, []byte("answer")); err != nil {
				t.Fatalf("send the answer: %v", err)
			}
			if got := s.receiveGSS(gssEncapsulation, len("answer")); string(got) != "answer" {
				t.Errorf("the client got %q, want %q", got, "answer")
			}
			s.expectHeldClosed()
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
