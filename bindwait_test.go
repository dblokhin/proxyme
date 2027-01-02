package proxyme

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The tests of this file hold the promises about the time in which BIND waits for its peer: from the first reply until
// the expected peer is accepted, which is when Accept of the listener has returned its connection. They hold for every
// kind of client connection, also with GSSAPI.
// Source of all of them: issue #9. "Follows" and "chosen by the agents" in the comments refer to it.

// waitKind is a kind of client whose BIND waits.
type waitKind struct {
	name string
	wrap func(net.Conn) io.ReadWriteCloser
	gss  bool // the client authenticates by GSSAPI
}

// forEachWaitKind runs the test in parallel for every kind of client.
func forEachWaitKind(t *testing.T, test func(t *testing.T, kind waitKind)) {
	t.Helper()
	kinds := []waitKind{{"GSSAPI", clientKinds[0].wrap, true}}
	for _, kind := range clientKinds {
		kinds = append(kinds, waitKind{kind.name, kind.wrap, false})
	}
	for _, kind := range kinds {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			test(t, kind)
		})
	}
}

// bindWait describes a session in which BIND waits for its peer. The zero values are the defaults.
type bindWait struct {
	kind       waitKind
	opts       Options                 // Listen: a TCP listener on the local host
	command    []byte                  // BIND for localPeer
	with       []byte                  // data that the client sends right after the command, before the first reply
	thenEnd    bool                    // the client finishes sending right after this
	unbuffered bool                    // a write of the proxy to the client waits until the client reads
	conn       func(net.Conn) net.Conn // wraps the proxy's end of the client connection, beneath kind.wrap
	accepted   func(net.Conn) net.Conn // wraps the connections that the default listener accepts
}

// waiting is such a session after the first reply.
type waiting struct {
	*session
	listener       net.Listener // the default one, nil if the test has its own
	raw            net.Conn     // the client's end without GSSAPI
	closedAtReturn bool         // the client connection was closed when Handle returned, to be read after that
}

func (b bindWait) start(t *testing.T) *waiting {
	t.Helper()
	w := &waiting{}

	if b.opts.Listen == nil {
		b.opts.Listen, w.listener = listenOnce(t)
		if b.accepted != nil {
			ls := wrapListener{w.listener, b.accepted}
			b.opts.Listen = func() (net.Listener, error) { return ls, nil }
		}
	}
	if b.kind.gss && b.opts.GSSAPI == nil {
		b.opts.GSSAPI = func() (GSSAPI, error) { return maskGSSAPI{}, nil }
	}
	if b.command == nil {
		b.command = commandTo(bind, localPeer)
	}

	socks5 := newSOCKS5(t, b.opts)
	held := make(chan net.Conn, 1)
	serve := func(conn io.ReadWriteCloser, onError func(error)) {
		socks5.Handle(conn, onError)
		w.closedAtReturn = (<-held).SetDeadline(time.Time{}) != nil
	}
	wrap := func(conn net.Conn) io.ReadWriteCloser {
		held <- conn
		if b.conn != nil {
			conn = b.conn(conn)
		}
		return b.kind.wrap(conn)
	}
	startAny := startSession
	if b.unbuffered {
		startAny = startUnbufferedSession
	}
	w.session = startAny(t, serve, wrap)
	w.raw = w.client

	if b.kind.gss {
		w.greetGSS()
		w.sendGSSCommand(b.command)
		w.client = &gssClient{Conn: w.raw}
	} else {
		w.greet()
		w.send(b.command...)
	}
	if len(b.with) > 0 {
		w.send(b.with...)
	}
	if b.thenEnd {
		w.finish()
	}
	w.expectReply(succeeded)
	return w
}

// finish ends the sending direction of the client.
func (w *waiting) finish() {
	w.t.Helper()
	if err := w.client.(endingConn).CloseWrite(); err != nil {
		w.t.Fatalf("close write: %v", err)
	}
}

// connect lets the expected peer connect to the default listener.
func (w *waiting) connect() *net.TCPConn {
	w.t.Helper()
	peer, err := net.Dial("tcp", w.listener.Addr().String())
	if err != nil {
		w.t.Fatalf("dial the BIND address: %v", err)
	}
	w.t.Cleanup(func() { _ = peer.Close() })
	return peer.(*net.TCPConn)
}

// expectReleased checks that Handle has returned after it has closed the client connection and the default listener.
func (w *waiting) expectReleased() []error {
	w.t.Helper()
	errs := w.expectReturn()
	if !w.closedAtReturn {
		w.t.Errorf("the client connection was still open when Handle returned, onError got %q", errs)
	}
	if w.listener != nil {
		expectListenerClosed(w.t, w.listener)
	}
	return errs
}

// gssClient is the client's end of a connection after the GSSAPI authentication with maskGSSAPI. It sends and receives
// data in GSSAPI messages.
type gssClient struct {
	net.Conn
	rest []byte
}

// gssMaxPart is the largest part of the data that gssClient puts into one message.
const gssMaxPart = gssMaxTokenSize

func (c *gssClient) Read(p []byte) (int, error) {
	for len(c.rest) == 0 {
		head := make([]byte, 4)
		if _, err := io.ReadFull(c.Conn, head); err != nil {
			return 0, err
		}
		if head[0] != subnVersion || head[1] != gssEncapsulation {
			return 0, fmt.Errorf("head of a GSSAPI message: %v", head)
		}
		token := make([]byte, int(head[2])<<8|int(head[3]))
		if _, err := io.ReadFull(c.Conn, token); err != nil {
			return 0, err
		}
		c.rest = mask(token)
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func (c *gssClient) Write(p []byte) (int, error) {
	for sent := 0; sent < len(p); {
		part := p[sent:min(len(p), sent+gssMaxPart)]
		if _, err := c.Conn.Write(gssMessage(gssEncapsulation, mask(part))); err != nil {
			return sent, err
		}
		sent += len(part)
	}
	return len(p), nil
}

func (c *gssClient) CloseWrite() error { return c.Conn.(*net.TCPConn).CloseWrite() }

// answer is what the peer sends to the client in the tests. With GSSAPI it is a single portion, and nothing may follow:
// relaying to such a client stops after the first one, see issue #12.
func (k waitKind) answer() []byte {
	if k.gss {
		return []byte("answer")
	}
	return pattern(1 << 20)
}

// If the client closes its connection while BIND waits, and has sent nothing since its command, the listener and
// the client connection are closed without a second reply, and Handle returns. All this happens at once, not after
// BindTimeout, and also if BindTimeout is negative (off).
// Reason: an abandoned BIND must not hold a port and a goroutine.
// Source: follows.
//
// The same happens if the client ends only its sending direction: it counts as having left.
// Reason: TCP shows no difference between the two. Waiting on would hold the port for every client that simply exits.
// Source: chosen by the agents.
//
// onError is called exactly once, with an error that matches the one that the client connection has returned, here
// io.EOF.
// Reason: the command was not fulfilled, and the program can see why. The handshake reports a client that leaves
// in the same way.
// Source: chosen by the agents.
//
// A stranger that has connected before changes nothing.
// Reason: it does not end the wait, so it must not end the watch over the client either.
// Source: chosen by the agents.
func TestBindWait_endsWhenClientLeaves(t *testing.T) {
	for limitName, limit := range map[string]time.Duration{"default BindTimeout": 0, "BindTimeout off": -1} {
		b := bindWait{opts: Options{BindTimeout: limit}}

		t.Run(limitName+", connection closed", func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				b := b
				b.kind = kind
				w := b.start(t)
				_ = w.client.Close()
				w.expectOneError(io.EOF)
				w.expectReleased()
			})
		})

		t.Run(limitName+", sending direction ended", func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				b := b
				b.kind = kind
				w := b.start(t)
				time.Sleep(shortLimit / 4)
				w.finish()
				expectStream(t, w.client, nil) // no second reply
				w.expectOneError(io.EOF)
				w.expectReleased()
			})
		})

		t.Run(limitName+", sending direction ended right after the command", func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				b := b
				b.kind, b.thenEnd = kind, true
				w := b.start(t)
				expectStream(t, w.client, nil)
				w.expectOneError(io.EOF)
				w.expectReleased()
			})
		})

		t.Run(limitName+", after a stranger", func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				b := b
				b.kind, b.command = kind, commandTo(bind, tcpAddr("10.1.2.3", 20))
				w := b.start(t)
				expectClosed(t, "stranger", w.connect())
				w.finish()
				expectStream(t, w.client, nil)
				w.expectOneError(io.EOF)
				w.expectReleased()
			})
		})
	}
}

// firstError keeps the first error that Read of the connection has returned.
type firstError struct {
	net.Conn
	mu  sync.Mutex
	err error
}

func (c *firstError) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		c.err = err
	}
	return n, err
}

func (c *firstError) get() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// shortDeadlineConn sets a short deadline of its own for each Read.
type shortDeadlineConn struct{ net.Conn }

func (c shortDeadlineConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(shortLimit))
	return c.Conn.Read(p)
}

var errUndecodable = errors.New("undecodable, refused by the test")

// pickyGSSAPI cannot decode the data "undecodable".
type pickyGSSAPI struct{ maskGSSAPI }

func (g pickyGSSAPI) Decode(token []byte) ([]byte, error) {
	if string(mask(token)) == "undecodable" {
		return nil, errUndecodable
	}
	return g.maskGSSAPI.Decode(token)
}

// If reading from the client fails in another way while BIND waits, the same happens as when the client leaves:
// the listener and the client connection are closed without a second reply, Handle returns at once, and onError is called
// exactly once, with an error that matches the one of the client connection. Such a failure is a reset, an invalid GSSAPI
// message or a deadline that the connection of the package user sets by itself.
// Reason: the connection cannot be used any more, and relaying ends in the same cases, see
// TestHalfClose_failureEndsSession.
// Source: chosen by the agents.
func TestBindWait_endsWhenReadingFromClientFails(t *testing.T) {
	t.Run("reset", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			var conn *firstError
			w := bindWait{kind: kind, conn: func(c net.Conn) net.Conn {
				conn = &firstError{Conn: c}
				return conn
			}}.start(t)
			reset(w.raw.(*net.TCPConn))

			w.expectReleased()
			if err := conn.get(); err == nil || errors.Is(err, net.ErrClosed) {
				t.Fatalf("Read of the client connection returned %v, want the reset", err)
			}
			w.expectOneError(conn.get())
		})
	})

	t.Run("unexpected end", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			w := bindWait{kind: kind, conn: func(c net.Conn) net.Conn { return truncate(c) }}.start(t)
			w.finish()
			expectStream(t, w.client, nil)
			w.expectOneError(io.ErrUnexpectedEOF)
			w.expectReleased()
		})
	})

	t.Run("own deadline of the connection", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			w := bindWait{kind: kind, conn: func(c net.Conn) net.Conn { return shortDeadlineConn{c} }}.start(t)
			expectStream(t, w.client, nil)
			w.expectOneError(os.ErrDeadlineExceeded)
			w.expectReleased()
		})
	})

	gss := bindWait{kind: waitKind{"GSSAPI", clientKinds[0].wrap, true}}
	gss.opts.GSSAPI = func() (GSSAPI, error) { return pickyGSSAPI{}, nil }

	t.Run("GSSAPI message that cannot be decoded", func(t *testing.T) {
		t.Parallel()
		w := gss.start(t)
		w.send([]byte("undecodable")...)
		expectStream(t, w.client, nil)
		w.expectOneError(errUndecodable)
		w.expectReleased()
	})

	t.Run("GSSAPI message of a wrong type", func(t *testing.T) {
		t.Parallel()
		w := gss.start(t)
		if _, err := w.raw.Write(gssMessage(gssProtection, mask([]byte{1}))); err != nil {
			t.Fatalf("client write: %v", err)
		}
		expectStream(t, w.client, nil)
		if errs := w.expectReleased(); len(errs) != 1 || errors.Is(errs[0], os.ErrDeadlineExceeded) {
			t.Errorf("onError got %q, want one error about the message", errs)
		}
	})
}

// If the client sends data while BIND waits, the wait goes on. When the peer is accepted, it gets the data complete and
// in order, followed by what the client sends later. If the client has ended its sending direction after the data,
// the peer gets the data and then the end, and the client still gets everything that the peer sends.
// Reason: the proxy reads from the client during the wait to notice that it leaves, and this must not cost any data.
// Source: chosen by the agents.
func TestBindWait_keepsDataOfClient(t *testing.T) {
	tests := []struct {
		name string
		with string   // sent right after the command
		data [][]byte // sent during the wait, with pauses
	}{
		{name: "one byte", data: [][]byte{pattern(1)}},
		{name: "several portions", data: [][]byte{[]byte("one"), []byte("two"), pattern(5000), []byte("three")}},
		{name: "right after the command", with: "zero", data: [][]byte{[]byte("one")}},
		{name: "32 KB", data: [][]byte{pattern(32 << 10)}},
		{name: "1 MB", data: [][]byte{pattern(1 << 20)}},
	}

	test := func(t *testing.T, b bindWait, portions [][]byte, endEarly bool) {
		w := b.start(t)
		client := w.client.(endingConn)
		early, late, answer := append(b.with, bytes.Join(portions, nil)...), []byte("late"), b.kind.answer()

		sent := make(chan error, 1)
		go func() {
			_ = client.SetWriteDeadline(time.Now().Add(patience))
			for _, portion := range portions {
				time.Sleep(shortLimit / 20)
				if _, err := client.Write(portion); err != nil {
					sent <- err
					return
				}
			}
			if endEarly {
				sent <- client.CloseWrite()
				return
			}
			sent <- nil
		}()
		time.Sleep(shortLimit / 2)

		peer := w.connect()
		w.expectReply(succeeded)
		if got := receive(t, peer, len(early)); !bytes.Equal(got, early) {
			t.Fatalf("the peer got %d bytes that differ from the ones sent during the wait", len(got))
		}
		if err := <-sent; err != nil {
			t.Fatalf("send during the wait: %v", err)
		}
		if endEarly {
			late = nil
		} else if err := sendAndEnd(client, late); err != nil {
			t.Fatalf("send during relaying: %v", err)
		}
		expectStream(t, peer, late)

		go func() { sent <- sendAndEnd(peer, answer) }()
		expectStream(t, w.client, answer)
		if err := <-sent; err != nil {
			t.Errorf("send the answer: %v", err)
		}
		if errs := w.expectReleased(); len(errs) > 0 {
			t.Errorf("onError got %q, want no call", errs)
		}
	}

	for _, tt := range tests {
		for endName, endEarly := range map[string]bool{"": false, ", then the end": true} {
			for limitName, limit := range map[string]time.Duration{"idle limit": 0, "no idle limit": -1} {
				t.Run(tt.name+endName+", "+limitName, func(t *testing.T) {
					forEachWaitKind(t, func(t *testing.T, kind waitKind) {
						b := bindWait{kind: kind, with: []byte(tt.with), opts: Options{IdleTimeout: limit}}
						test(t, b, tt.data, endEarly)
					})
				})
			}
		}
	}

	// A GSSAPI message without data is no end of the stream.
	t.Run("empty GSSAPI message before the data", func(t *testing.T) {
		t.Parallel()
		w := bindWait{kind: waitKind{"GSSAPI", clientKinds[0].wrap, true}}.start(t)
		if _, err := w.raw.Write(gssMessage(gssEncapsulation, nil)); err != nil {
			t.Fatalf("client write: %v", err)
		}
		time.Sleep(shortLimit / 4)
		w.send([]byte("early")...)
		time.Sleep(shortLimit / 4)
		peer := w.connect()
		w.expectReply(succeeded)
		if got := receive(t, peer, len("early")); string(got) != "early" {
			t.Errorf("the peer got %q, want %q", got, "early")
		}
		expectRelayed(t, w.client, peer)
		expectRelayed(t, peer, w.client)
	})
}

// The first data that the client sends after a wait extends IdleTimeout like all other data, and the time of the wait
// does not count for it.
// Reason: the proxy has begun to read from the client before relaying, and this must not shorten a session.
// Source: follows from the documentation of IdleTimeout.
func TestBindWait_firstDataExtendsIdleTimeout(t *testing.T) {
	const limit = time.Second

	forEachWaitKind(t, func(t *testing.T, kind waitKind) {
		w := bindWait{kind: kind, opts: Options{IdleTimeout: limit}}.start(t)
		time.Sleep(limit * 6 / 10)
		peer := w.connect()
		w.expectReply(succeeded)
		time.Sleep(limit * 6 / 10)
		expectRelayed(t, w.client, peer)
		time.Sleep(limit * 6 / 10)
		expectRelayed(t, peer, w.client)
	})
}

// If the client has sent data while BIND waits and leaves before the peer comes, the wait ends at the latest with
// BindTimeout, not earlier. onError gets an error that matches os.ErrDeadlineExceeded. A client that has ended only its
// sending direction gets the second reply X'06' (TTL expired).
// Reason: the end comes after the data in the stream. Reading on to find it would mean to hold any amount of data
// or to lose it.
// Source: chosen by the agents.
func TestBindWait_clientLeavesAfterData(t *testing.T) {
	const limit = 2 * shortLimit

	start := func(t *testing.T, kind waitKind) *waiting {
		w := bindWait{kind: kind, opts: Options{BindTimeout: limit}}.start(t)
		w.send([]byte("early")...)
		time.Sleep(shortLimit / 4)
		return w
	}

	t.Run("sending direction ended", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			w := start(t, kind)
			w.finish()
			w.expectReply(ttlExpired)
			w.expectNotBefore(limit)
			expectStream(t, w.client, nil)
			w.expectOneError(os.ErrDeadlineExceeded)
			w.expectReleased()
		})
	})

	t.Run("connection closed", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			w := start(t, kind)
			_ = w.client.Close()
			// The second reply can fail too, because nobody takes it.
			if errs := w.expectReleased(); len(errs) == 0 || !errors.Is(errs[0], os.ErrDeadlineExceeded) {
				t.Errorf("onError got %q, want first an error that matches %q", errs, os.ErrDeadlineExceeded)
			}
			w.expectNotBefore(limit)
		})
	})
}

// countingConn counts the bytes that are read from the connection. Read fills p as far as the client sends enough, and
// gives the end of the stream together with the last data, as io.Reader allows.
type countingConn struct {
	net.Conn
	taken *atomic.Int64
}

func (c countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	for more := 0; err == nil && n < len(p); n += more {
		_ = c.Conn.SetReadDeadline(time.Now().Add(shortLimit / 10))
		more, err = c.Conn.Read(p[n:])
	}
	_ = c.Conn.SetReadDeadline(time.Time{})
	c.taken.Add(int64(n))
	if n > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
		err = nil // the client has sent no more for now
	}
	return n, err
}

// countingGSSAPI counts the bytes of decoded data.
type countingGSSAPI struct {
	maskGSSAPI
	taken *atomic.Int64
}

func (g countingGSSAPI) Decode(token []byte) ([]byte, error) {
	g.taken.Add(int64(len(token)))
	return g.maskGSSAPI.Decode(token)
}

// However much data the client sends while BIND waits, the proxy takes at most 64 KB of it. The rest waits in
// the connection of the client, and the peer gets all of it later. With GSSAPI the limit counts the data
// without the frame of the messages.
// Reason: a client must not fill the memory of the proxy.
// Source: chosen by the agents.
func TestBindWait_takesAtMost64KB(t *testing.T) {
	const limit = 64 << 10

	for _, size := range []int{limit - 1, limit, limit + 1, 2 << 20} {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				var taken atomic.Int64
				b := bindWait{kind: kind}
				if kind.gss {
					b.opts.GSSAPI = func() (GSSAPI, error) { return countingGSSAPI{taken: &taken}, nil }
				} else {
					b.conn = func(c net.Conn) net.Conn { return countingConn{c, &taken} }
				}
				w := b.start(t)
				before, data := taken.Load(), pattern(size)

				sent := make(chan error, 1)
				go func() { sent <- sendAndEnd(w.client.(endingConn), data) }()
				time.Sleep(shortLimit)
				if got := taken.Load() - before; got > limit {
					t.Errorf("the proxy has taken %d bytes during the wait, want at most %d", got, limit)
				}

				peer := w.connect()
				w.expectReply(succeeded)
				expectStream(t, peer, data)
				if err := <-sent; err != nil {
					t.Errorf("send: %v", err)
				}
			})
		})
	}
}

// When the expected peer is accepted, the listener is closed before the client gets the second reply. Relaying is not
// affected.
// Reason: BIND serves one peer, nobody needs the port any more.
// Source: follows.
func TestBindWait_acceptedPeerReleasesPort(t *testing.T) {
	forEachWaitKind(t, func(t *testing.T, kind waitKind) {
		w := bindWait{kind: kind, unbuffered: true}.start(t)
		peer := w.connect()
		if got := w.receive(1); got[0] != protoVersion { // the proxy waits until the client takes the rest
			t.Fatalf("the second reply starts with %v", got)
		}
		expectListenerClosed(t, w.listener)
		if rest := w.receive(9); rest[0] != uint8(succeeded) {
			t.Fatalf("reply status %d, want %d", rest[0], succeeded)
		}

		time.Sleep(shortLimit / 4)
		expectRelayed(t, w.client, peer)
		expectRelayed(t, peer, w.client)
	})
}

// finishingConn is a connection whose client can finish sending, which net.Pipe does not offer.
type finishingConn struct {
	net.Conn
	finished chan struct{} // the client has finished
	noticed  chan struct{} // gets a value when Read returns the end
}

func newFinishingConn(conn net.Conn) *finishingConn {
	return &finishingConn{conn, make(chan struct{}), make(chan struct{}, 100)}
}

func (c *finishingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) { // only finish sets a deadline
		c.noticed <- struct{}{}
		return n, io.EOF
	}
	return n, err
}

func (c *finishingConn) SetReadDeadline(time.Time) error { return nil }

// finish ends the sending direction of the client and gives the proxy time to act on it.
func (c *finishingConn) finish() {
	_ = c.Conn.SetReadDeadline(time.Now())
	select {
	case <-c.noticed:
	case <-time.After(shortLimit): // nobody reads at the moment
	}
	time.Sleep(shortLimit / 4)
}

// askedConn calls a function when somebody asks for its remote address for the first time.
type askedConn struct {
	*net.TCPConn
	once  *sync.Once
	asked func()
}

func (c askedConn) RemoteAddr() net.Addr {
	c.once.Do(c.asked)
	return c.TCPConn.RemoteAddr()
}

// If the client ends its sending direction after the peer has been accepted, it is a half-close during relaying,
// also if the second reply is not sent yet: the peer gets the end, and the client gets the second reply and everything
// that the peer sends.
// Reason: the promise of TestHalfClose_otherDirectionGoesOn begins where the wait ends, without a gap.
// Source: chosen by the agents.
func TestBindWait_clientFinishesAfterPeerIsAccepted(t *testing.T) {
	// expectHalfClose checks the rest of the session. unread is the part of the second reply that the client
	// has not read yet.
	expectHalfClose := func(w *waiting, peer *net.TCPConn, unread int, answer []byte) {
		w.t.Helper()
		if reply := w.receive(unread); reply[unread-9] != uint8(succeeded) {
			w.t.Fatalf("status of the second reply %d, want %d", reply[unread-9], succeeded)
		}
		expectStream(w.t, peer, nil)
		time.Sleep(shortLimit / 4)

		sent := make(chan error, 1)
		go func() { sent <- sendAndEnd(peer, answer) }()
		expectStream(w.t, w.client, answer)
		if err := <-sent; err != nil {
			w.t.Errorf("send the answer: %v", err)
		}
		if errs := w.expectReleased(); len(errs) > 0 {
			w.t.Errorf("onError got %q, want no call", errs)
		}
	}

	t.Run("while the second reply is being sent", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			var conn *finishingConn
			w := bindWait{kind: kind, unbuffered: true, conn: func(c net.Conn) net.Conn {
				conn = newFinishingConn(c)
				return conn
			}}.start(t)
			peer := w.connect()
			w.receive(1)
			conn.finish()
			expectHalfClose(w, peer, 9, kind.answer())
		})
	})

	// The first thing that the proxy can do with an accepted connection is to ask for its address.
	t.Run("right after Accept has returned", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			var conn *finishingConn
			w := bindWait{
				kind:       kind,
				unbuffered: true,
				conn: func(c net.Conn) net.Conn {
					conn = newFinishingConn(c)
					return conn
				},
				accepted: func(c net.Conn) net.Conn {
					return askedConn{c.(*net.TCPConn), new(sync.Once), func() { conn.finish() }}
				},
			}.start(t)
			expectHalfClose(w, w.connect(), 10, kind.answer())
		})
	})
}

// failingListener fails with err when it is closed, by whomever.
type failingListener struct {
	*peerListener
	err error
}

func (l failingListener) Accept() (net.Conn, error) {
	conn, err := l.peerListener.Accept()
	if err != nil {
		return nil, l.err
	}
	return conn, nil
}

// If BIND fails after the first reply for a reason other than the client, the client gets a second reply, and then
// Handle closes the client connection before it returns. The reply is X'06' (TTL expired) if BindTimeout has expired,
// and X'01' (general failure) if the listener fails or the peer has no TCP address. onError is called once.
// Reason: the proxy is reading from the client at this moment, and for a connection without deadlines only closing ends
// that. Otherwise a goroutine would stay behind and take bytes from the caller. RFC 1928 demands closing
// after a failure.
// Source: chosen by the agents.
func TestBindWait_failureClosesClientConnection(t *testing.T) {
	expectFailure := func(w *waiting, status commandStatus) error {
		w.t.Helper()
		w.expectReply(status)
		expectStream(w.t, w.client, nil)
		errs := w.expectReleased()
		if len(errs) != 1 {
			w.t.Fatalf("onError got %q, want one error", errs)
		}
		return errs[0]
	}

	for name, data := range map[string]string{"BindTimeout": "", "BindTimeout after data of the client": "early"} {
		t.Run(name, func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				w := bindWait{kind: kind, opts: Options{BindTimeout: shortLimit}}.start(t)
				if data != "" {
					w.send([]byte(data)...)
				}
				if err := expectFailure(w, ttlExpired); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("onError got %q, want an error that matches %q", err, os.ErrDeadlineExceeded)
				}
			})
		})
	}

	for name, failure := range map[string]error{
		"listener fails":                 errors.New("refused by the test"),
		"listener closed by the program": net.ErrClosed,
	} {
		t.Run(name, func(t *testing.T) {
			forEachWaitKind(t, func(t *testing.T, kind waitKind) {
				ls := failingListener{newPeerListener(), failure}
				listen := func() (net.Listener, error) { return ls, nil }
				w := bindWait{kind: kind, opts: Options{Listen: listen}}.start(t)
				time.Sleep(shortLimit / 4)
				_ = ls.Close()
				if err := expectFailure(w, sockFailure); !errors.Is(err, failure) {
					t.Errorf("onError got %q, want an error that matches %q", err, failure)
				}
			})
		})
	}

	t.Run("peer without a TCP address", func(t *testing.T) {
		forEachWaitKind(t, func(t *testing.T, kind waitKind) {
			ls := newPeerListener()
			w := bindWait{kind: kind, opts: Options{Listen: ls.listen}, command: bindToIP(net.IPv4zero.To4())}.start(t)
			peer := ls.connect(t, &net.UnixAddr{Name: "@peer", Net: "unix"})
			_ = expectFailure(w, sockFailure)
			expectClosed(t, "peer", peer)
			select {
			case <-ls.closed:
			default:
				t.Error("the BIND listener is still open")
			}
		})
	})
}

// If the client leaves and the peer connects at the same moment, BIND may end or connect the two. In both cases
// no connection and no listener stays open, and onError is called at most once.
// Reason: the order cannot be known, but nothing may leak.
// Source: chosen by the agents.
func TestBindWait_clientLeavesWhenPeerConnects(t *testing.T) {
	forEachWaitKind(t, func(t *testing.T, kind waitKind) {
		for i := range 100 {
			ls := newPeerListener()
			w := bindWait{kind: kind, opts: Options{Listen: ls.listen}}.start(t)

			left := make(chan struct{})
			go func() {
				defer close(left)
				time.Sleep(time.Duration(i%10) * 10 * time.Microsecond)
				_ = w.client.Close()
			}()
			time.Sleep(time.Duration(i/10) * 10 * time.Microsecond)
			peer := ls.connect(t, localPeer)
			<-left

			// The connection of the peer cannot end only one direction, so the session does not go on without the client.
			if errs := w.expectReleased(); len(errs) > 1 {
				t.Fatalf("onError got %q, want at most one error", errs)
			}
			select {
			case <-ls.closed:
			default:
				t.Fatal("the BIND listener is still open")
			}
			select {
			case <-ls.incoming: // the proxy has never accepted it
			default:
				expectClosed(t, "peer", peer) // maybe a moment after the return of Handle
			}
		}
	})
}
