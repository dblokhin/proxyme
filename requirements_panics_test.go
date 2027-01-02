package proxyme

import (
	"cmp"
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// The tests TestClientConnection_* of this file hold the promises about a panic in code of the package user that the
// library does not call in the goroutine of Handle: in the methods of the connections, of the listener and of GSSAPI.
// Together with TestClientConnection_closedAfterPanic they make one rule:
//
//   - If Handle still waits for the operation, the caller of Handle gets the panic: recover() around the call returns the
//     same value, without a wrapper. Everything that the session holds has been closed before, and onError is not called.
//   - If Handle does not wait for the operation any more, the panic is dropped.
//   - In no case does a panic end the process.
//
// Reason: the caller can recover only in its own goroutine, and one session must not end all others.
// Source: issue #38. What the agents have chosen there is marked in the comments.
//
// Each session runs in a bubble of testing/synctest over connections in memory, so "at once" means that no time passes on
// the fake clock. A panic that nobody recovers ends the whole test binary, so a broken promise may show as such a panic.
// All tests are meant to be run with -race.

// traps make calls of the user's code panic. A call has the name of its place, such as "client.Read" or "Decode", and
// this name is also the value of the panic. They also count the calls of Close for everything that the session has got.
type traps struct {
	mu     sync.Mutex
	set    map[string]trap
	closes map[string]int
}

type trap struct {
	wait  func() // what the call does before, nil if nothing
	quiet bool   // the call only waits and does not panic
}

func newTraps() *traps { return &traps{set: make(map[string]trap), closes: make(map[string]int)} }

// at makes the calls at these places panic from now on.
func (p *traps) at(places ...string) { p.after(nil, places...) }

// after is at for calls that panic only when wait has returned.
func (p *traps) after(wait func(), places ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, place := range places {
		p.set[place] = trap{wait: wait}
	}
}

// delay makes the calls at the place wait without a panic.
func (p *traps) delay(wait func(), place string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.set[place] = trap{wait: wait, quiet: true}
}

// pass is what each call does at its place.
func (p *traps) pass(place string) {
	p.mu.Lock()
	trap, found := p.set[place]
	p.mu.Unlock()
	if !found {
		return
	}
	if trap.wait != nil {
		trap.wait()
	}
	if !trap.quiet {
		panic(place)
	}
}

// give notes that the session has got something that it has to close.
func (p *traps) give(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closes[name] += 0
}

func (p *traps) countClose(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closes[name]++
}

// counted returns how often everything that the session has got was closed until now.
func (p *traps) counted() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return maps.Clone(p.closes)
}

// trappedConn is the proxy's end of a connection, its name is "client" or "remote".
type trappedConn struct {
	*memoryConn
	name  string
	traps *traps
}

func (c trappedConn) Read(p []byte) (int, error) {
	n, err := c.memoryConn.Read(p)
	c.traps.pass(c.name + ".Read")
	return n, err
}

func (c trappedConn) Write(p []byte) (int, error) {
	c.traps.pass(c.name + ".Write")
	return c.memoryConn.Write(p)
}

func (c trappedConn) CloseWrite() error {
	c.traps.pass(c.name + ".CloseWrite")
	return c.memoryConn.CloseWrite()
}

func (c trappedConn) RemoteAddr() net.Addr {
	c.traps.pass(c.name + ".RemoteAddr")
	return c.memoryConn.RemoteAddr()
}

func (c trappedConn) Close() error {
	c.traps.countClose(c.name)
	err := c.memoryConn.Close()
	c.traps.pass(c.name + ".Close")
	return err
}

// trappedListener is the listener of BIND.
type trappedListener struct {
	*peerListener
	traps *traps
	deaf  bool // its Close does not wake a waiting Accept
}

func (l trappedListener) Accept() (net.Conn, error) {
	conn, err := l.peerListener.Accept()
	l.traps.pass("Accept")
	if err == nil {
		l.traps.give("remote")
	}
	return conn, err
}

func (l trappedListener) Close() error {
	l.traps.countClose("listener")
	if !l.deaf {
		_ = l.peerListener.Close()
	}
	l.traps.pass("listener.Close")
	return nil
}

// trappedGSSAPI is maskGSSAPI with traps in the methods that the relaying uses.
type trappedGSSAPI struct {
	maskGSSAPI
	traps *traps
}

func (g trappedGSSAPI) Encode(data []byte) ([]byte, error) {
	g.traps.pass("Encode")
	return g.maskGSSAPI.Encode(data)
}

func (g trappedGSSAPI) Decode(token []byte) ([]byte, error) {
	g.traps.pass("Decode")
	return g.maskGSSAPI.Decode(token)
}

// trapOptions describe a session whose connections, listener and GSSAPI have traps.
type trapOptions struct {
	command     commandType   // connect or bind, 0 if the session must reach neither Connect nor Listen
	gss         bool          // the client authenticates by GSSAPI
	idleTimeout time.Duration // 0: off
	bindTimeout time.Duration // default DefaultBindTimeout, negative: off
	failure     error         // what Connect or Listen returns instead of a result
	deaf        bool          // Close of the listener does not wake Accept
	onError     func(error)   // is called in addition
}

// trappedSession is such a session after the login.
type trappedSession struct {
	*session
	traps    *traps
	raw      *memoryConn        // the client's end without GSSAPI
	remote   *memoryConn        // the end of the server of CONNECT or of the peer of BIND
	arrive   func()             // lets the peer of BIND connect
	stop     context.CancelFunc // ends the context of the session
	command  commandType
	released chan struct{} // closed by release

	// The following is to be read after the return.
	recovered     any            // the panic that the caller has got
	closedThen    map[string]int // the calls of Close until the caller has got the panic, or until the return
	closedAtError []int          // the calls of Close of the client connection until each call of onError
}

func (o trapOptions) start(t *testing.T) *trappedSession {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	s := &trappedSession{traps: newTraps(), stop: stop, command: o.command, released: make(chan struct{})}
	t.Cleanup(stop)

	end, proxy := newMemoryConn(t, namedPeer, tcpAddr("192.0.2.1", 1081))
	s.remote = end
	remote := trappedConn{proxy, "remote", s.traps}
	listener := newPeerListener()
	t.Cleanup(func() { _ = listener.Close() }) // ends an Accept that Close of a deaf listener has not woken
	s.arrive = func() { listener.incoming <- remote }

	operations := NewMockOperations(gomock.NewController(t))
	switch o.command {
	case connect:
		operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
			DoAndReturn(func(context.Context, int, []byte, int) (net.Conn, error) {
				s.traps.pass("Connect")
				if o.failure != nil {
					return nil, o.failure
				}
				s.traps.give("remote")
				return remote, nil
			})
	case bind:
		operations.EXPECT().Listen().DoAndReturn(func() (net.Listener, error) {
			s.traps.pass("Listen")
			if o.failure != nil {
				return nil, o.failure
			}
			s.traps.give("listener")
			return trappedListener{listener, s.traps, o.deaf}, nil
		})
	}
	svc := &SOCKS5{
		auth:             byAnyLogin(trappedGSSAPI{traps: s.traps}),
		connect:          operations.Connect,
		listen:           operations.Listen,
		resolve:          operations.Resolve,
		handshakeTimeout: DefaultHandshakeTimeout,
		bindTimeout:      cmp.Or(o.bindTimeout, DefaultBindTimeout),
		idleTimeout:      o.idleTimeout,
	}

	serve := func(conn io.ReadWriteCloser, onError func(error)) {
		defer func() {
			s.recovered = recover()
			s.closedThen = s.traps.counted()
		}()
		svc.HandleContext(ctx, conn, func(err error) {
			s.closedAtError = append(s.closedAtError, s.traps.counted()["client"])
			onError(err)
			if o.onError != nil {
				o.onError(err)
			}
		})
	}
	s.traps.give("client")
	s.session = startMemorySession(t, serve, func(conn net.Conn) io.ReadWriteCloser {
		return trappedConn{conn.(*memoryConn), "client", s.traps}
	})
	s.raw = s.client.(*memoryConn)

	if o.gss {
		s.greetGSS()
		s.client = &gssClient{Conn: s.raw}
	} else {
		s.greet()
	}
	return s
}

// request sends the command for namedPeer.
func (s *trappedSession) request() {
	s.t.Helper()
	s.send(commandTo(s.command, namedPeer)...)
}

// wait brings a session of BIND to the wait for its peer.
func (s *trappedSession) wait() {
	s.t.Helper()
	s.request()
	s.expectReply(succeeded)
	synctest.Wait()
}

// relay brings the session to relaying. No time passes.
func (s *trappedSession) relay() {
	s.t.Helper()
	s.request()
	if s.command == bind {
		s.expectReply(succeeded)
		s.arrive()
	}
	s.expectReply(succeeded)
	synctest.Wait()
}

// clientSends and remoteSends send data and do not wait until it is taken.
func (s *trappedSession) clientSends() { sendLater(s.client) }
func (s *trappedSession) remoteSends() { sendLater(s.remote) }

func sendLater(conn net.Conn) {
	_ = conn.SetWriteDeadline(time.Time{}) // the one of the last message of the client may still be set
	go func() { _, _ = conn.Write([]byte("data")) }()
}

// takeReplies lets the client take everything that the proxy still sends.
func (s *trappedSession) takeReplies() {
	_ = s.raw.SetReadDeadline(time.Time{}) // the one of the last reply may still be set
	go func() { _, _ = io.Copy(io.Discard, s.raw) }()
}

// untilReleased is a wait for a trap. It ends by release, and at the end of the test.
func (s *trappedSession) untilReleased() func() {
	s.t.Cleanup(s.release)
	return func() { <-s.released }
}

func (s *trappedSession) release() {
	if !isClosed(s.released) {
		close(s.released)
	}
}

// expectClosedOnce checks that everything that the session has got was closed before the return, each by one call of
// Close, and that no further call follows.
func (s *trappedSession) expectClosedOnce() {
	s.t.Helper()
	s.expectReturn()
	for name, calls := range s.closedThen {
		assert.Equal(s.t, 1, calls, "calls of Close of the %s until the return", name)
	}
	time.Sleep(time.Hour)
	synctest.Wait()
	require.Equal(s.t, s.closedThen, s.traps.counted(), "calls of Close an hour after the return")
}

// expectPanic checks that the caller gets the panic of one of these places exactly after the time d from now on, that
// everything was closed before, and that onError was not called.
func (s *trappedSession) expectPanic(d time.Duration, places ...string) {
	s.t.Helper()
	expectAfter(s.t, d, func() { s.expectReturn() })
	require.Contains(s.t, places, s.recovered, "the panic that the caller gets")
	s.expectClosedOnce()
	require.Empty(s.t, s.expectReturn(), "onError was called")
}

// expectDropped checks that the caller has got no panic and that onError was called once, with an error that matches
// want. release then lets the operation go on that Handle has left behind, and this must change nothing.
func (s *trappedSession) expectDropped(d time.Duration, want error) {
	s.t.Helper()
	expectAfter(s.t, d, func() { s.expectOneError(want) })
	s.release()
	time.Sleep(time.Hour)
	synctest.Wait()
	require.Nil(s.t, s.recovered, "the caller got a panic")
	s.expectOneError(want)
	for name, calls := range s.traps.counted() {
		assert.Equal(s.t, 1, calls, "calls of Close of the %s", name)
	}
}

// relayPlaces are the places where a panic can happen while data is relayed, and what makes the proxy call them.
var relayPlaces = []struct {
	place string
	gss   bool // only with GSSAPI
	act   func(s *trappedSession)
}{
	{"client.Read", false, (*trappedSession).clientSends},
	{"remote.Write", false, (*trappedSession).clientSends},
	{"Decode", true, (*trappedSession).clientSends},
	{"remote.Read", false, (*trappedSession).remoteSends},
	{"client.Write", false, (*trappedSession).remoteSends},
	{"Encode", true, (*trappedSession).remoteSends},
	{"client.CloseWrite", false, func(s *trappedSession) { _ = s.remote.CloseWrite() }},
	{"remote.CloseWrite", false, func(s *trappedSession) { _ = s.raw.CloseWrite() }},
}

// forEachRelayPlace runs the test for each of these places: after CONNECT and BIND, with the idle limit and without it,
// without encapsulation and with GSSAPI.
func forEachRelayPlace(t *testing.T, test func(t *testing.T, o trapOptions, place string, act func(*trappedSession))) {
	t.Helper()
	for name, c := range relayCases {
		for _, p := range relayPlaces {
			for _, gss := range []bool{false, true} {
				if p.gss && !gss {
					continue
				}
				full := name + ", " + p.place
				if gss {
					full += ", GSSAPI"
				}
				t.Run(full, func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						test(t, trapOptions{command: c.command, idleTimeout: c.idleTimeout, gss: gss}, p.place, p.act)
					})
				})
			}
		}
	}
}

// While data is relayed after CONNECT or BIND, with IdleTimeout and without it, a panic in Read, Write or CloseWrite of
// the client connection or of the remote connection, or in Encode or Decode of GSSAPI, reaches the caller of Handle with
// its value, whatever the direction is.
// Reason: the caller of Handle can recover only in its own goroutine. One session must not end all others.
// Source: issue #38.
//
// Before, the library has called Close of the client connection, of the remote connection and of the listener of BIND, each
// exactly once, also counted after the return. onError is not called.
// Reason: a program that recovers relies on the same rule as after a return, and it learns of the end in one way, not in
// two.
// Source: issue #38.
//
// The caller gets the panic at once, although the other direction still waits for data.
// Reason: the same as for an error that ends the session.
// Source: chosen by the agents in issue #38.
func TestClientConnection_closedAfterPanicOfRelaying(t *testing.T) {
	t.Parallel()

	forEachRelayPlace(t, func(t *testing.T, o trapOptions, place string, act func(*trappedSession)) {
		s := o.start(t)
		s.relay()
		s.traps.at(place)
		act(s)
		s.expectPanic(0, place)
	})
}

// A panic while data is relayed reaches the caller at once also if the other direction is stuck in a Write, or if the
// server has failed before and the client still has its 30 seconds to take the rest of the answer.
// Reason: the same as for an error that ends the session.
// Source: chosen by the agents in issue #38.
func TestClientConnection_panicDoesNotWaitForOtherDirection(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		place string
		act   func(s *trappedSession)
	}{
		"client does not take the answer": {"client.Read", func(s *trappedSession) {
			s.remoteSends()
			synctest.Wait()
			s.clientSends()
		}},
		"server does not take the request": {"remote.Read", func(s *trappedSession) {
			s.clientSends()
			synctest.Wait()
			s.remoteSends()
		}},
	}
	for name, c := range relayCases {
		for situation, tt := range tests {
			t.Run(name+", "+situation, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					s := trapOptions{command: c.command, idleTimeout: c.idleTimeout}.start(t)
					s.relay()
					s.traps.at(tt.place)
					tt.act(s)
					s.expectPanic(0, tt.place)
				})
			})
		}
		t.Run(name+", server has failed", func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := trapOptions{command: c.command, idleTimeout: c.idleTimeout}.start(t)
				s.relay()
				_ = s.remote.Close()
				s.clientSends() // the Write to the server fails
				time.Sleep(time.Second)
				synctest.Wait()
				require.False(t, isClosed(s.done), "the session has ended before the panic")

				s.traps.at("client.Read")
				s.clientSends()
				s.expectPanic(0, "client.Read")
			})
		})
	}
}

// While BIND waits for its peer, a panic in Read of the client connection or in Decode of GSSAPI reaches the caller of
// Handle with its value. The client gets no second reply. The client connection and the listener have been closed before,
// each by one call of Close, and onError is not called.
// Reason: as for a panic while data is relayed.
// Source: issue #38.
//
// This happens at once and not after BindTimeout, if Close of the listener wakes Accept.
// Reason: the same as for an error that ends the session.
// Source: chosen by the agents in issue #38.
func TestClientConnection_closedAfterPanicOfBindWait(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		args  trapOptions
		place string
	}{
		"Read":                 {trapOptions{command: bind}, "client.Read"},
		"Read, no BindTimeout": {trapOptions{command: bind, bindTimeout: -1}, "client.Read"},
		"Read with GSSAPI":     {trapOptions{command: bind, gss: true}, "client.Read"},
		"Decode":               {trapOptions{command: bind, gss: true}, "Decode"},
		"Decode, no BindTimeout": {
			trapOptions{command: bind, gss: true, bindTimeout: -1}, "Decode",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := tt.args.start(t)
				s.wait()
				s.traps.at(tt.place)
				s.clientSends()
				expectAfter(t, 0, func() { expectStream(t, s.raw, nil) })
				s.expectPanic(0, tt.place)
			})
		})
	}
}

// A panic in Close of the BIND listener reaches the caller of Handle with its value, at the latest when the wait for the
// peer ends: because the client leaves, because the peer has been accepted, or by BindTimeout or the end of the context.
// The client connection, the listener and the accepted peer have been closed before, each by one call of Close, and onError
// is not called.
// Reason: as for a panic while data is relayed.
// Source: issue #38.
//
// If such a Close has not woken Accept, the wait ends by BindTimeout or the end of the context. (With neither of them the
// panic never arrives. This is a known limit, which the documentation of Options.Listen names.)
// Reason: the library cannot interrupt an Accept that Close does not wake.
// Source: issue #38.
func TestClientConnection_closedAfterPanicOfListenerClose(t *testing.T) {
	t.Parallel()

	leaves := func(s *trappedSession) { _ = s.raw.Close() }
	accepted := func(s *trappedSession) { s.arrive() }
	stopped := func(s *trappedSession) { s.stop() }
	nothing := func(*trappedSession) {}

	tests := map[string]struct {
		args  trapOptions
		act   func(s *trappedSession)
		after time.Duration
	}{
		"client leaves":                         {trapOptions{}, leaves, 0},
		"client leaves, no BindTimeout":         {trapOptions{bindTimeout: -1}, leaves, 0},
		"peer is accepted":                      {trapOptions{}, accepted, 0},
		"peer is accepted, no BindTimeout":      {trapOptions{bindTimeout: -1}, accepted, 0},
		"peer is accepted, GSSAPI":              {trapOptions{gss: true}, accepted, 0},
		"context ends":                          {trapOptions{}, stopped, 0},
		"context ends, no BindTimeout":          {trapOptions{bindTimeout: -1}, stopped, 0},
		"BindTimeout":                           {trapOptions{}, nothing, DefaultBindTimeout},
		"Accept is not woken, peer is accepted": {trapOptions{deaf: true}, accepted, 0},
		"Accept is not woken, context ends":     {trapOptions{deaf: true}, stopped, 0},
		"Accept is not woken, BindTimeout":      {trapOptions{deaf: true}, nothing, DefaultBindTimeout},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				o := tt.args
				o.command = bind
				s := o.start(t)
				s.wait()
				s.takeReplies()
				s.traps.at("listener.Close")
				tt.act(s)
				s.expectPanic(tt.after, "listener.Close")
			})
		})
	}

	// Here Accept still waits after the panic. Nothing forbids that it arrives before the wait ends.
	ends := map[string]struct {
		args trapOptions
		end  func(s *trappedSession)
	}{
		"client leaves, Accept is not woken, BindTimeout": {
			trapOptions{command: bind, deaf: true},
			func(*trappedSession) { time.Sleep(DefaultBindTimeout) },
		},
		"client leaves, Accept is not woken, context ends": {
			trapOptions{command: bind, deaf: true, bindTimeout: -1},
			func(s *trappedSession) {
				time.Sleep(time.Hour)
				s.stop()
			},
		},
	}
	for name, tt := range ends {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := tt.args.start(t)
				s.wait()
				s.traps.at("listener.Close")
				leaves(s)
				tt.end(s)
				s.expectPanic(0, "listener.Close")
			})
		})
	}
}

// If Close of the client connection, of the remote connection, of the peer of BIND or of the listener panics, alone or after
// another panic, the others are still closed, each by exactly one call of Close. The caller of Handle gets one of the panics,
// and onError is not called.
// Reason: a program that recovers relies on the same rule as after a return.
// Source: issue #38.
func TestClientConnection_closedAfterPanicOfClose(t *testing.T) {
	t.Parallel()

	type test struct {
		args   trapOptions
		phase  func(s *trappedSession) // brings the session to where act happens
		places []string
		act    func(s *trappedSession)
	}
	waiting, relaying := (*trappedSession).wait, (*trappedSession).relay
	finish := func(s *trappedSession) {
		_ = s.raw.CloseWrite()
		_ = s.remote.CloseWrite()
	}
	tests := map[string]test{
		"wait of BIND, Read panics": {
			trapOptions{command: bind}, waiting, []string{"client.Read", "listener.Close", "client.Close"},
			func(s *trappedSession) {
				s.clientSends()
				s.takeReplies()
			},
		},
		"peer of BIND is accepted": {
			trapOptions{command: bind}, waiting, []string{"listener.Close", "remote.Close", "client.Close"},
			func(s *trappedSession) {
				s.arrive()
				s.takeReplies()
			},
		},
	}
	for name, c := range relayCases {
		args := trapOptions{command: c.command, idleTimeout: c.idleTimeout}
		tests[name+", client"] = test{args, relaying, []string{"client.Close"}, finish}
		tests[name+", remote side"] = test{args, relaying, []string{"remote.Close"}, finish}
		tests[name+", both"] = test{args, relaying, []string{"client.Close", "remote.Close"}, finish}
		tests[name+", Read panics"] = test{
			args, relaying, []string{"client.Read", "client.Close", "remote.Close"}, (*trappedSession).clientSends,
		}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := tt.args.start(t)
				tt.phase(s)
				s.traps.at(tt.places...)
				tt.act(s)
				s.expectPanic(0, tt.places...)
			})
		})
	}
}

// If RemoteAddr of a connection that the BIND listener has just returned panics, the caller of Handle gets the panic.
// This connection, the client connection and the listener have been closed before, each by one call of Close, and onError is
// not called.
// Reason: otherwise the connection leaks. The rule holds for every panic that reaches the caller, not for a list of
// methods.
// Source: chosen by the agents in issue #38.
func TestClientConnection_closedAfterPanicOfRemoteAddr(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := trapOptions{command: bind}.start(t)
		s.wait()
		s.takeReplies()
		s.traps.at("remote.RemoteAddr")
		s.arrive()
		s.expectPanic(0, "remote.RemoteAddr")
	})
}

var errOfCommand = errors.New("refused by the test")

// If a panic ends a session whose command has been refused or has failed before, the caller of Handle gets the panic, and
// onError is not called at all, also not with the reason of the refusal. Example: Options.Connect returns
// ErrConnectionRefused, and then Write of the reply panics.
// Reason: the caller learns of the end of the session in one way, not in two.
// Source: issue #38.
func TestClientConnection_panicAfterRefusalIsNotReported(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		args  trapOptions
		place string
		after time.Duration
	}{
		"CONNECT fails, Write":         {trapOptions{command: connect, failure: ErrConnectionRefused}, "client.Write", 0},
		"CONNECT fails, Close":         {trapOptions{command: connect, failure: ErrConnectionRefused}, "client.Close", 0},
		"CONNECT fails, Encode":        {trapOptions{command: connect, failure: errOfCommand, gss: true}, "Encode", 0},
		"BIND fails, Write":            {trapOptions{command: bind, failure: errOfCommand}, "client.Write", 0},
		"BIND fails, Close":            {trapOptions{command: bind, failure: errOfCommand}, "client.Close", 0},
		"unknown command, Write":       {trapOptions{command: 9}, "client.Write", 0},
		"unknown command, Close":       {trapOptions{command: 9}, "client.Close", 0},
		"BindTimeout of BIND, Write":   {trapOptions{command: bind}, "client.Write", DefaultBindTimeout},
		"BindTimeout of BIND, Close":   {trapOptions{command: bind}, "client.Close", DefaultBindTimeout},
		"BindTimeout of BIND, Encode":  {trapOptions{command: bind, gss: true}, "Encode", DefaultBindTimeout},
		"not offered command, Close":   {trapOptions{command: udpAssoc}, "client.Close", 0},
		"not offered command, Write":   {trapOptions{command: udpAssoc}, "client.Write", 0},
		"CONNECT fails, GSSAPI, Write": {trapOptions{command: connect, failure: errOfCommand, gss: true}, "client.Write", 0},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := tt.args.start(t)
				if tt.after > 0 {
					s.wait()
					s.traps.at(tt.place)
				} else {
					s.traps.at(tt.place)
					s.request()
				}
				s.takeReplies()
				s.expectPanic(tt.after, tt.place)
			})
		})
	}
}

// onError is called only after the client connection has been closed. This also holds for the reason of a refusal, which is
// known before the reply is sent. The errors come in the order in which they have happened: first the reason of the
// refusal, then the failure of the reply.
// Reason: until the reply has been sent, nobody knows whether a panic will end the session, and then onError must not be
// called.
// Source: chosen by the agents in issue #38.
func TestClientConnection_closedBeforeErrorsAreReported(t *testing.T) {
	t.Parallel()

	takes := func(s *trappedSession) { s.takeReplies() }
	leaves := func(s *trappedSession) { _ = s.raw.Close() }
	refused := trapOptions{command: connect, failure: ErrConnectionRefused}

	tests := map[string]struct {
		args  trapOptions
		phase func(s *trappedSession) // brings the session to where act happens
		act   func(s *trappedSession)
		after time.Duration
		want  []error
	}{
		"CONNECT fails": {refused, (*trappedSession).request, takes, 0, []error{ErrConnectionRefused}},
		"CONNECT fails, client leaves before the reply": {
			refused, (*trappedSession).request, leaves, 0, []error{ErrConnectionRefused, io.ErrClosedPipe},
		},
		"CONNECT fails, client does not take the reply": {
			refused, (*trappedSession).request, func(*trappedSession) {}, limitOfRefusal,
			[]error{ErrConnectionRefused, os.ErrDeadlineExceeded},
		},
		"CONNECT fails, context ends before the reply is taken": {
			refused, (*trappedSession).request,
			func(s *trappedSession) {
				synctest.Wait()
				s.stop()
			}, 0, []error{ErrConnectionRefused, context.Canceled},
		},
		"BIND fails": {
			trapOptions{command: bind, failure: errOfCommand}, (*trappedSession).request, takes, 0, []error{errOfCommand},
		},
		"BindTimeout": {
			trapOptions{command: bind}, (*trappedSession).wait, takes, DefaultBindTimeout, []error{os.ErrDeadlineExceeded},
		},
		"client leaves during the wait of BIND": {
			trapOptions{command: bind}, (*trappedSession).wait, leaves, 0, []error{io.EOF},
		},
		"context ends while data is relayed": {
			trapOptions{command: connect}, (*trappedSession).relay, func(s *trappedSession) { s.stop() }, 0,
			[]error{context.Canceled},
		},
		"not offered command": {
			trapOptions{command: udpAssoc}, (*trappedSession).request, takes, 0, []error{errUnsupportedCommand},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := tt.args.start(t)
				tt.phase(s)
				tt.act(s)
				var errs []error
				expectAfter(t, tt.after, func() { errs = s.expectReturn() })
				require.Len(t, errs, len(tt.want), "calls of onError")
				for i, want := range tt.want {
					require.ErrorIs(t, errs[i], want)
					require.Equal(t, 1, s.closedAtError[i], "calls of Close of the client until call %d of onError", i)
				}
			})
		})
	}
}

// If onError panics, the caller of Handle gets the panic, the client connection has been closed by one call of Close, and
// onError is not called again, although there was a second error to report.
// Reason: the panic ends the session, and the caller learns of this in one way.
// Source: accepted with issue #22, the rest from issue #38.
func TestClientConnection_panicOfOnErrorIsItsLastCall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := trapOptions{
			command: connect, failure: ErrConnectionRefused, onError: func(error) { panic("onError") },
		}.start(t)
		s.request()
		_ = s.raw.Close() // the reply fails, this is the second error
		expectAfter(t, 0, func() { s.expectOneError(ErrConnectionRefused) })
		require.Equal(t, "onError", s.recovered, "the panic that the caller gets")
		s.expectClosedOnce()
		s.expectOneError(ErrConnectionRefused)
	})
}

// If both directions of the relaying panic at the same moment, the caller of Handle gets one of the panics, whichever.
// None ends the process. Everything has been closed once before, and onError is not called.
// Reason: the order of two goroutines cannot be promised.
// Source: issue #38.
func TestClientConnection_severalPanicsAtOnce(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		places []string
		act    func(s *trappedSession)
	}{
		"Read": {[]string{"client.Read", "remote.Read"}, func(s *trappedSession) {
			s.clientSends()
			s.remoteSends()
		}},
		"Write": {[]string{"client.Write", "remote.Write"}, func(s *trappedSession) {
			s.clientSends()
			s.remoteSends()
		}},
		"Encode and Decode": {[]string{"Encode", "Decode"}, func(s *trappedSession) {
			s.clientSends()
			s.remoteSends()
		}},
		"CloseWrite": {[]string{"client.CloseWrite", "remote.CloseWrite"}, func(s *trappedSession) {
			_ = s.raw.CloseWrite()
			_ = s.remote.CloseWrite()
		}},
	}
	for name, c := range relayCases {
		for places, tt := range tests {
			t.Run(name+", "+places, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					s := trapOptions{command: c.command, idleTimeout: c.idleTimeout, gss: true}.start(t)
					s.relay()
					s.traps.after(s.untilReleased(), tt.places...)
					tt.act(s)
					synctest.Wait() // both directions are about to panic
					s.release()
					s.expectPanic(0, tt.places...)
				})
			})
		}
	}
}

// If something else ends the session at the moment of a panic, either outcome is fine: the caller of Handle gets the panic
// and onError is not called, or there is no panic and onError is called once as usual. This holds for a time limit that
// expires, for the end of the context and for a failure of a connection. Everything has been closed once in both cases.
// Reason: the order of two goroutines cannot be promised.
// Source: issue #38 for the limit and the context, chosen by the agents there for the failure.
func TestClientConnection_panicAtEndOfSession(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		args trapOptions
		act  func(s *trappedSession) // Read of the client connection panics at the same moment
		want error
	}{
		"IdleTimeout": {trapOptions{command: connect, idleTimeout: DefaultIdleTimeout}, func(s *trappedSession) {
			time.Sleep(DefaultIdleTimeout)
			s.release()
		}, os.ErrDeadlineExceeded},
		"BindTimeout": {trapOptions{command: bind}, func(s *trappedSession) {
			s.takeReplies()
			time.Sleep(DefaultBindTimeout)
			s.release()
		}, os.ErrDeadlineExceeded},
		"context ends while data is relayed": {trapOptions{command: connect}, func(s *trappedSession) {
			s.release()
			s.stop()
		}, context.Canceled},
		"context ends while BIND waits": {trapOptions{command: bind}, func(s *trappedSession) {
			s.release()
			s.stop()
		}, context.Canceled},
		"client connection fails": {trapOptions{command: connect}, func(s *trappedSession) {
			_ = s.raw.other.SetWriteDeadline(time.Now())
			s.remoteSends()
			s.release()
		}, os.ErrDeadlineExceeded},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := tt.args.start(t)
				if tt.args.command == bind {
					s.wait()
				} else {
					s.relay()
				}
				s.traps.after(s.untilReleased(), "client.Read")
				s.clientSends()
				tt.act(s)

				expectAfter(t, 0, func() { s.expectReturn() })
				s.expectClosedOnce()
				if s.recovered != nil {
					require.Equal(t, "client.Read", s.recovered, "the panic that the caller gets")
					require.Empty(t, s.expectReturn(), "onError was called in addition to the panic")
					return
				}
				s.expectOneError(tt.want)
			})
		})
	}
}

// If Handle has returned, because a time limit has expired or the context has ended, and then a Read, Write, CloseWrite,
// Encode or Decode of the relaying that it has left behind panics, the panic is dropped: the process lives, and onError is
// not called once more. It has been called once, with what has ended the session.
// Reason: there is no caller any more who could recover.
// Source: issue #38.
func TestClientConnection_latePanicOfRelayingIsDropped(t *testing.T) {
	t.Parallel()

	forEachRelayPlace(t, func(t *testing.T, o trapOptions, place string, act func(*trappedSession)) {
		s := o.start(t)
		s.relay()
		s.traps.after(s.untilReleased(), place)
		act(s)
		synctest.Wait() // the operation is running

		if o.idleTimeout > 0 {
			s.expectDropped(o.idleTimeout, os.ErrDeadlineExceeded)
			return
		}
		s.stop()
		s.expectDropped(0, context.Canceled)
	})
}

// The same holds for the operations before the relaying: for Options.Connect, Options.Listen and Accept of the listener,
// and for a Read or Decode that has begun while BIND waits for its peer, also if the session ends only while it sends the
// second reply.
// Reason: there is no caller any more who could recover.
// Source: issue #38.
func TestClientConnection_latePanicBeforeRelayingIsDropped(t *testing.T) {
	t.Parallel()

	login := func(*trappedSession) {}
	waiting, request := (*trappedSession).wait, (*trappedSession).request
	sends := func(s *trappedSession) {
		s.takeReplies()
		s.clientSends()
	}
	arrives := func(s *trappedSession) {
		s.takeReplies()
		s.arrive()
	}
	// The client sends data, then its peer connects, but the client does not take the second reply.
	sendsBeforeReply := func(s *trappedSession) {
		s.clientSends()
		synctest.Wait()
		s.arrive()
	}
	canceled := func(s *trappedSession) { s.stop() }
	expires := func(*trappedSession) {}

	tests := map[string]struct {
		args  trapOptions
		phase func(s *trappedSession) // brings the session to where act happens
		place string
		act   func(s *trappedSession) // starts the operation
		end   func(s *trappedSession)
		after time.Duration
		want  error
	}{
		"Connect, context ends": {trapOptions{command: connect}, login, "Connect", request, canceled, 0, context.Canceled},
		"Listen, context ends":  {trapOptions{command: bind}, login, "Listen", request, canceled, 0, context.Canceled},
		"Accept, context ends":  {trapOptions{command: bind}, waiting, "Accept", arrives, canceled, 0, context.Canceled},
		"Accept, BindTimeout": {
			trapOptions{command: bind}, waiting, "Accept", arrives, expires, DefaultBindTimeout, os.ErrDeadlineExceeded,
		},
		"Read, context ends": {trapOptions{command: bind}, waiting, "client.Read", sends, canceled, 0, context.Canceled},
		"Read, BindTimeout": {
			trapOptions{command: bind}, waiting, "client.Read", sends, expires, DefaultBindTimeout, os.ErrDeadlineExceeded,
		},
		"Decode, context ends": {trapOptions{command: bind, gss: true}, waiting, "Decode", sends, canceled, 0, context.Canceled},
		"Read during the second reply, context ends": {
			trapOptions{command: bind}, waiting, "client.Read", sendsBeforeReply, canceled, 0, context.Canceled,
		},
		"Read during the second reply, HandshakeTimeout": {
			trapOptions{command: bind}, waiting, "client.Read", sendsBeforeReply, expires, DefaultHandshakeTimeout,
			os.ErrDeadlineExceeded,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := tt.args.start(t)
				tt.phase(s)
				s.traps.after(s.untilReleased(), tt.place)
				tt.act(s)
				synctest.Wait() // the operation is running
				tt.end(s)
				s.expectDropped(tt.after, tt.want)
			})
		})
	}

	// The library may hold back Encode of the last reply while Decode is running. Then the limit of this reply ends the
	// session, and its error is the second one. So this case fixes neither the number of the errors nor the time.
	t.Run("Decode, BindTimeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			s := trapOptions{command: bind, gss: true}.start(t)
			s.wait()
			s.traps.after(s.untilReleased(), "Decode")
			sends(s)
			time.Sleep(DefaultBindTimeout + DefaultHandshakeTimeout)
			errs := s.expectReturn()
			require.NotEmpty(t, errs, "calls of onError")
			for _, err := range errs {
				require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			}

			s.release()
			s.expectClosedOnce()
			require.Nil(t, s.recovered, "the caller got a panic")
			require.Equal(t, errs, s.expectReturn(), "calls of onError after the late panic")
		})
	})
}

// If Options.Connect, Options.Listen or Accept returns a connection or a listener after the context has ended or the time
// limit has expired, it is closed by one call of Close. If this Close panics, the panic is dropped: the process lives, and
// onError is not called once more. It has been called once, with what has ended the session.
// Reason: there is no caller any more who could recover.
// Source: issue #38.
func TestClientConnection_panicOfLateCloseIsDropped(t *testing.T) {
	t.Parallel()

	request := (*trappedSession).request
	arrives := func(s *trappedSession) {
		s.wait()
		s.takeReplies()
		s.arrive()
	}
	tests := map[string]struct {
		command commandType
		late    string // the operation that returns late
		closed  string // what it returns
		act     func(s *trappedSession)
		expires bool // the session ends by BindTimeout, otherwise by the context
	}{
		"Connect":             {connect, "Connect", "remote", request, false},
		"Listen":              {bind, "Listen", "listener", request, false},
		"Accept":              {bind, "Accept", "remote", arrives, false},
		"Accept, BindTimeout": {bind, "Accept", "remote", arrives, true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := trapOptions{command: tt.command}.start(t)
				s.traps.delay(s.untilReleased(), tt.late)
				s.traps.at(tt.closed + ".Close")
				tt.act(s)
				synctest.Wait() // the operation is running
				require.NotContains(t, s.traps.counted(), tt.closed, "the operation has returned too early")

				if tt.expires {
					s.expectDropped(DefaultBindTimeout, os.ErrDeadlineExceeded)
				} else {
					s.stop()
					s.expectDropped(0, context.Canceled)
				}
				require.Contains(t, s.traps.counted(), tt.closed, "the operation has not returned")
			})
		})
	}
}

// If BIND has accepted its peer, and the Read of the client connection that has begun during the wait panics while the
// client is getting the second reply, the caller of Handle gets the panic at the latest when relaying begins. Everything has
// been closed once before, and onError is not called.
// Reason: a panic that interrupts the reply would gain nothing.
// Source: chosen by the agents in issue #38.
func TestClientConnection_panicDuringSecondReplyOfBind(t *testing.T) {
	t.Parallel()

	for name, place := range map[string]string{"Read": "client.Read", "Decode": "Decode"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := trapOptions{command: bind, gss: true}.start(t)
				s.wait()
				s.traps.after(s.untilReleased(), place)
				s.clientSends()
				synctest.Wait()
				s.arrive()
				synctest.Wait() // the second reply waits for the client
				s.release()
				synctest.Wait()
				s.takeReplies()
				s.expectPanic(0, place)
			})
		})
	}
}
