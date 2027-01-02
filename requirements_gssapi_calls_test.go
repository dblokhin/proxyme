package proxyme

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Requirements for how the library calls an implementation of GSSAPI after the negotiation: Encode and Decode of one
// session are called one after another, never two at a time, and the library has copied the result of a call before
// the next one begins. The comments of the tests call this the exclusion.
// Reason: native GSSAPI contexts and simple implementations are not safe for two calls at once, and an implementation
// may return the same memory from every call. Without the exclusion the data of a transfer in both directions is damaged.
//
// Source of all of them: the owner in issue #41.
//
// Each test runs in a bubble of testing/synctest over connections in memory. All tests are meant to be run with -race.

// stuckData is the data for which a method of newStuckGSSAPI does not return. What the other direction sends then
// is waitingData.
const (
	stuckData   = "stuck"
	waitingData = "waiting"
)

// stuckCall is the call of a method that does not return until the test lets it.
type stuckCall struct {
	began      chan struct{} // closed when the call has begun
	finish     func(error)   // lets the call return its data or the error, only the first use counts
	overlapped atomic.Bool   // another call of any method has begun while this one was running
}

// newStuckGSSAPI returns an implementation that protects data as maskGSSAPI does. Its method Decode or Encode, whichever
// stuckMethod names, hangs as soon as it gets stuckData. The end of the test lets it return.
func newStuckGSSAPI(t *testing.T, stuckMethod string) (*MockGSSAPI, *stuckCall) {
	t.Helper()
	gssapi, call := NewMockGSSAPI(gomock.NewController(t)), &stuckCall{began: make(chan struct{})}
	result := make(chan error, 1)
	var once sync.Once
	call.finish = func(err error) { once.Do(func() { result <- err }) }
	t.Cleanup(func() { call.finish(nil) })

	var running atomic.Bool
	method := func(name string) func([]byte) ([]byte, error) {
		return func(data []byte) ([]byte, error) {
			if running.Load() {
				call.overlapped.Store(true)
			}
			res := mask(data)
			if name != stuckMethod || string(data) != stuckData && string(res) != stuckData {
				return res, nil
			}
			running.Store(true)
			close(call.began)
			err := <-result
			running.Store(false)
			return res, err
		}
	}
	gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptContext)
	gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptProtectionLevel)
	gssapi.EXPECT().Decode(gomock.Any()).MinTimes(1).DoAndReturn(method("Decode"))
	gssapi.EXPECT().Encode(gomock.Any()).MinTimes(1).DoAndReturn(method("Encode"))
	return gssapi, call
}

// expectBegun checks that the call has begun and is the only one.
func (c *stuckCall) expectBegun(t *testing.T) {
	t.Helper()
	synctest.Wait()
	require.True(t, isClosed(c.began), "the method that has to hang was not called")
	c.expectAlone(t)
}

// expectAlone checks that no other call has begun during this one.
func (c *stuckCall) expectAlone(t *testing.T) {
	t.Helper()
	synctest.Wait()
	require.False(t, c.overlapped.Load(), "a method was called while another call was running")
}

// stuckEnds returns the end whose data gets stuck in the method, and the end whose data needs the other method.
func stuckEnds(stuckMethod string, client, remote net.Conn) (stuck, waiting net.Conn) {
	if stuckMethod == "Decode" {
		return client, remote
	}
	return remote, client
}

// sendText sends data that the proxy takes at once.
func sendText(t *testing.T, from net.Conn, text string) {
	t.Helper()
	_ = from.SetWriteDeadline(time.Now().Add(patience))
	_, err := from.Write([]byte(text))
	require.NoError(t, err, "send %q", text)
}

// While a session relays data in both directions, no call of Encode or Decode begins while another one is running. This
// holds after CONNECT and BIND, with and without IdleTimeout. The call that has waited follows as soon as the running one
// returns, so both sides get their data, and onError is not called.
// Reason: native GSSAPI contexts and simple implementations are not safe for two calls at once.
func TestGSSCalls_neverOverlap(t *testing.T) {
	t.Parallel()

	for _, stuckMethod := range []string{"Decode", "Encode"} {
		for relayName, relay := range relayCases {
			t.Run(stuckMethod+" is running, "+relayName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					gssapi, call := newStuckGSSAPI(t, stuckMethod)
					operations, remote := reaching(t, relay.command, nil)
					svc := &SOCKS5{
						auth:        byGSSAPI(gssapi),
						connect:     operations.Connect,
						listen:      operations.Listen,
						idleTimeout: relay.idleTimeout,
					}
					s := startGSSSession(t, svc.Handle)
					s.reach(relay.command)
					stuck, waiting := stuckEnds(stuckMethod, s.client, remote)

					sendText(t, stuck, stuckData)
					call.expectBegun(t)
					sendText(t, waiting, waitingData)
					time.Sleep(time.Minute)
					call.expectAlone(t)

					call.finish(nil)
					expectAfter(t, 0, func() {
						require.Equal(t, waitingData, string(receive(t, stuck, len(waitingData))))
						require.Equal(t, stuckData, string(receive(t, waiting, len(stuckData))))
					})
					require.NoError(t, s.raw.CloseWrite())
					require.NoError(t, remote.CloseWrite())
					require.Empty(t, s.expectBothClosed(s.raw, remote), "onError was called")
				})
			})
		}
	}
}

// oneMemoryGSSAPI protects data as maskGSSAPI does, but returns the same memory from every call of both methods. Each call
// takes some time, and it overwrites the memory at its start. Nothing in it orders the calls, so that -race sees it if
// the library does not. This is why it is no mock: a mock has a lock.
type oneMemoryGSSAPI struct {
	maskGSSAPI
	memory []byte
}

func (g oneMemoryGSSAPI) Encode(data []byte) ([]byte, error)  { return g.work(data), nil }
func (g oneMemoryGSSAPI) Decode(token []byte) ([]byte, error) { return g.work(token), nil }

func (g oneMemoryGSSAPI) work(data []byte) []byte {
	clear(g.memory)
	time.Sleep(time.Millisecond)
	res := g.memory[:copy(g.memory, mask(data))]
	time.Sleep(time.Millisecond)
	return res
}

// An implementation may return the same memory from every call of Encode and Decode and overwrite it at the start of each
// call. If the client and the other side send 1 MB each at the same time, both streams arrive complete, unchanged and
// in order, then the end of each, and onError is not called. There is no data race. This holds after CONNECT and
// BIND, with and without IdleTimeout.
// Reason: the library has copied the result of a call before the next call begins. Otherwise one direction would damage
// the data of the other one.
func TestGSSCalls_resultsMayShareMemory(t *testing.T) {
	t.Parallel()
	const size = 1 << 20

	for relayName, relay := range relayCases {
		t.Run(relayName, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations, remote := reaching(t, relay.command, nil)
				svc := &SOCKS5{
					auth:        byGSSAPI(oneMemoryGSSAPI{memory: make([]byte, gssMaxTokenSize)}),
					connect:     operations.Connect,
					listen:      operations.Listen,
					idleTimeout: relay.idleTimeout,
				}
				s := startGSSSession(t, svc.Handle)
				s.reach(relay.command)

				request, answer := pattern(size), mask(pattern(size))
				sent, arrived := make(chan error, 2), make(chan []byte, 1)
				go func() { sent <- sendAndEnd(s.client.(endingConn), request) }()
				go func() { sent <- sendAndEnd(remote, answer) }()
				_ = remote.SetReadDeadline(time.Now().Add(patience))
				go func() {
					got, _ := io.ReadAll(remote) // what is missing after an error shows in the data
					arrived <- got
				}()

				expectStream(t, s.client, answer)
				expectSame(t, <-arrived, request)
				require.NoError(t, <-sent)
				require.NoError(t, <-sent)
				require.Empty(t, s.expectBothClosed(s.raw, remote), "onError was called")
			})
		})
	}
}

// If the client does not read, so that writing to it blocks, and goes on sending, the other side gets everything that
// the client sends and then the end of the stream. When the client reads again, it gets everything, too, and onError is
// not called. This holds after CONNECT and BIND, with and without IdleTimeout.
// Reason: writing to the network is outside of the exclusion. Otherwise one slow direction would stop the other one, and
// two sides that wait for each other would never end.
func TestGSSCalls_blockedWriteStopsNothing(t *testing.T) {
	t.Parallel()

	for relayName, relay := range relayCases {
		t.Run(relayName, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations, remote := reaching(t, relay.command, nil)
				svc := &SOCKS5{
					auth:        byGSSAPI(maskGSSAPI{}),
					connect:     operations.Connect,
					listen:      operations.Listen,
					idleTimeout: relay.idleTimeout,
				}
				s := startGSSSession(t, svc.Handle)
				s.reach(relay.command)

				answer, sent := pattern(200_000), make(chan error, 1)
				go func() { sent <- sendAndEnd(remote, answer) }()
				synctest.Wait()
				require.Empty(t, sent, "the proxy has taken the whole answer although the client does not read")

				passOn(t, s.client.(endingConn), remote, pattern(1<<20))
				expectStream(t, s.client, answer)
				require.NoError(t, <-sent)
				require.Empty(t, s.expectBothClosed(s.raw, remote), "onError was called")
			})
		})
	}
}

// If the client sends nothing, or only a part of a message, so that reading from it blocks, it gets everything that
// the other side sends and then the end of the stream. What it sends later still arrives, and onError is not called. This
// holds after CONNECT and BIND, with and without IdleTimeout.
// Reason: reading from the network is outside of the exclusion, for the same reason as writing, see
// TestGSSCalls_blockedWriteStopsNothing.
func TestGSSCalls_blockedReadStopsNothing(t *testing.T) {
	t.Parallel()
	const late = "late"
	message := gssLogin.pack([]byte(late))

	for name, size := range map[string]int{
		"nothing":                     0,
		"a part of the head":          1,
		"the head":                    gssHeadSize,
		"all but the end of the data": len(message) - 1,
	} {
		for relayName, relay := range relayCases {
			t.Run(name+", "+relayName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					operations, remote := reaching(t, relay.command, nil)
					svc := &SOCKS5{
						auth:        byGSSAPI(maskGSSAPI{}),
						connect:     operations.Connect,
						listen:      operations.Listen,
						idleTimeout: relay.idleTimeout,
					}
					s := startGSSSession(t, svc.Handle)
					s.reach(relay.command)

					if size > 0 {
						sendText(t, s.raw, string(message[:size]))
					}
					synctest.Wait()
					passOn(t, remote, s.client.(endingConn), pattern(200_000))

					require.NoError(t, sendAndEnd(s.raw, message[size:]))
					expectStream(t, remote, []byte(late))
					require.Empty(t, s.expectBothClosed(s.raw, remote), "onError was called")
				})
			})
		}
	}
}

// A call of Encode or Decode that fails ends the exclusion: a call of the other method that has waited for it runs, and
// so does a later one. It does not matter whether the method returns an error, panics, or Encode returns an output that
// is too long for a message.
// Reason: the goroutine that waits must not stay forever.
//
// Who gets the panic is not promised here. So this test uses the connection of the client directly: in a session
// the panic could end the program.
func TestGSSCalls_failureLetsOtherMethodRun(t *testing.T) {
	t.Parallel()
	const text = "text"

	type args struct {
		failing string                 // the method that fails
		fail    func() ([]byte, error) // how
	}
	type mockSet struct {
		gssapi *MockGSSAPI
	}
	returnError := func() ([]byte, error) { return nil, errors.New("refused by the implementation") }
	panics := func() ([]byte, error) { panic("panic of the implementation") }
	tooLong := func() ([]byte, error) { return make([]byte, gssMaxTokenSize+1), nil }
	tests := map[string]struct {
		args args
	}{
		"Decode returns an error": {args{"Decode", returnError}},
		"Decode panics":           {args{"Decode", panics}},
		"Encode returns an error": {args{"Encode", returnError}},
		"Encode panics":           {args{"Encode", panics}},
		"Encode returns too much": {args{"Encode", tooLong}},
	}
	// The failing call begins, waits for goOn and fails. The other method does its work.
	setupMocks := func(t *testing.T, args args, began chan<- struct{}, goOn <-chan struct{}) mockSet {
		ms := mockSet{NewMockGSSAPI(gomock.NewController(t))}
		fail := func([]byte) ([]byte, error) {
			close(began)
			<-goOn
			return args.fail()
		}
		if args.failing == "Decode" {
			ms.gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(fail)
			ms.gssapi.EXPECT().Encode([]byte(text)).DoAndReturn(maskGSSAPI{}.Encode)
		} else {
			ms.gssapi.EXPECT().Encode(gomock.Any()).DoAndReturn(fail)
			ms.gssapi.EXPECT().Decode(mask([]byte(text))).DoAndReturn(maskGSSAPI{}.Decode)
		}
		return ms
	}

	for name, tt := range tests {
		for orderName, waits := range map[string]bool{"the other call waits": true, "the other call is later": false} {
			t.Run(name+", "+orderName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					began, goOn := make(chan struct{}), make(chan struct{})
					ms := setupMocks(t, tt.args, began, goOn)
					raw, proxy := newMemoryConn(t, nil, nil)
					client := &gssClient{Conn: raw}
					conn := &gssConn{raw: proxy, gssapi: ms.gssapi, turn: make(chan struct{}, 1)}

					read := func() string {
						got := make([]byte, len(text))
						n, _ := conn.Read(got)
						return string(got[:n])
					}
					write := func() string {
						_, _ = conn.Write([]byte(text))
						return ""
					}
					failing, other := read, write
					if tt.args.failing == "Encode" {
						failing, other = write, read
					}

					go func() { _, _ = client.Write([]byte(text)) }() // for the one that reads
					failed := make(chan struct{})
					go func() {
						defer close(failed)
						defer func() { _ = recover() }()
						failing()
					}()
					<-began

					result := make(chan string, 1)
					if waits {
						go func() { result <- other() }()
						synctest.Wait()
						close(goOn)
					} else {
						close(goOn)
						<-failed
						go func() { result <- other() }()
					}

					if tt.args.failing == "Decode" { // the other one writes
						require.Equal(t, text, string(receive(t, client, len(text))))
						return
					}
					select {
					case got := <-result:
						require.Equal(t, text, got)
					case <-time.After(patience):
						t.Fatal("the other method does not run")
					}
				})
			})
		}
	}
}

// stuckResults are the ways in which a method that has hung comes back after the end of its session.
var stuckResults = map[string]error{"returns data": nil, "returns an error": errors.New("refused by the implementation")}

// expectQuietEnd lets the method return after the end of the session and checks that onError is not called again. That
// all goroutines of the session end is checked by synctest.Test: it fails if one of them stays blocked.
func (c *stuckCall) expectQuietEnd(t *testing.T, s *session, result error) {
	t.Helper()
	before := len(s.expectReturn())
	c.expectAlone(t)
	c.finish(result)
	synctest.Wait()
	require.Len(t, s.expectReturn(), before, "calls of onError after the method has returned")
}

// If Encode or Decode hangs while the session relays data, and the other direction needs the other method, this method is
// not called before the first one returns. Handle still returns exactly when IdleTimeout expires or the context of
// HandleContext ends, and waits neither for the method that hangs nor for the one that waits. Both connections are
// closed, and onError gets one error, which matches os.ErrDeadlineExceeded or the error of the context. This holds after
// CONNECT and BIND.
// Reason: the exclusion must not take the end of the session away.
//
// When the method returns after this, with data or an error, the call that has waited may begin. onError is not called
// again, the library does not panic, and all goroutines of the session end.
// Reason: Handle does not wait for its goroutines, see TestGSSNegotiation_noRefusalIfSessionIsStopped, so they have to
// end by themselves.
func TestGSSCalls_hangingMethodKeepsNoSession(t *testing.T) {
	t.Parallel()

	stops := map[string]struct {
		idleTimeout time.Duration
		after       time.Duration // how long the session still runs, 0 means until IdleTimeout
		want        error
	}{
		"IdleTimeout":                   {time.Hour, 0, os.ErrDeadlineExceeded},
		"end of context":                {time.Hour, time.Minute, context.Canceled},
		"end of context, no idle limit": {0, time.Minute, context.Canceled},
	}

	for _, stuckMethod := range []string{"Decode", "Encode"} {
		for commandName, command := range relayCommands {
			for stopName, stop := range stops {
				for resultName, result := range stuckResults {
					t.Run(stuckMethod+" hangs, "+commandName+", "+stopName+", "+resultName, func(t *testing.T) {
						t.Parallel()
						synctest.Test(t, func(t *testing.T) {
							gssapi, call := newStuckGSSAPI(t, stuckMethod)
							operations, remote := reaching(t, command, nil)
							svc := &SOCKS5{
								auth:        byGSSAPI(gssapi),
								connect:     operations.Connect,
								listen:      operations.Listen,
								idleTimeout: stop.idleTimeout,
							}
							ctx, cancel := context.WithCancel(t.Context())
							defer cancel()
							s := startGSSSession(t, with(ctx, svc))
							s.reach(command)
							stuck, waiting := stuckEnds(stuckMethod, s.client, remote)

							sendText(t, stuck, stuckData)
							call.expectBegun(t)
							sendText(t, waiting, waitingData)
							after := stop.idleTimeout
							if stop.after != 0 {
								after = stop.after
								time.AfterFunc(after, cancel)
							}

							expectAfter(t, after, func() {
								errs := s.expectBothClosed(s.raw, remote)
								require.Len(t, errs, 1, "calls of onError")
								require.ErrorIs(t, errs[0], stop.want)
							})
							call.expectQuietEnd(t, s.session, result)
						})
					})
				}
			}
		}
	}
}

// bindWaits are the ways in which the wait of BIND for its peer comes to its second reply.
var bindWaits = map[string]struct {
	peer   bool // the peer arrives, otherwise BindTimeout expires
	reply  commandStatus
	within time.Duration // Decode that returns before this time lets the client get the reply
}{
	"peer arrives":        {true, succeeded, DefaultHandshakeTimeout},
	"BindTimeout expires": {false, ttlExpired, limitOfRefusal},
}

// stuckBind is a session of BIND in which Decode hangs.
type stuckBind struct {
	gssSession
	listener *peerListener
	peer     *memoryConn // the end of the peer, nil if there is none
	call     *stuckCall
}

// startStuckBind starts a session with the implementation of newStuckGSSAPI in which Decode hangs while BIND waits
// for its peer. Then the peer arrives or BindTimeout expires.
func startStuckBind(t *testing.T, ctx context.Context, peerArrives bool, handshakeTimeout time.Duration) stuckBind {
	t.Helper()
	gssapi, call := newStuckGSSAPI(t, "Decode")
	operations, listener := listening(t)
	svc := &SOCKS5{
		auth:             byGSSAPI(gssapi),
		listen:           operations.Listen,
		handshakeTimeout: handshakeTimeout,
		bindTimeout:      DefaultBindTimeout,
	}
	s := startGSSSession(t, with(ctx, svc))
	s.send(commandTo(bind, namedPeer)...)
	s.expectReply(succeeded)
	sendText(t, s.client, stuckData)
	call.expectBegun(t)

	var peer *memoryConn
	if peerArrives {
		time.Sleep(time.Minute)
		peer = listener.dial(t, namedPeer)
	} else {
		time.Sleep(DefaultBindTimeout)
	}
	call.expectAlone(t)
	return stuckBind{s, listener, peer, call}
}

// If Decode is still running when BIND has to send its second reply, because the peer has arrived or BindTimeout has
// expired, Encode is called for this reply only after Decode has returned. The client then gets the reply as usual:
//   - X'00' (succeeded) if this happens within HandshakeTimeout, and the peer gets the data of the client,
//   - X'06' (TTL expired) if this happens within 10 seconds.
//
// Reason: the exclusion also holds while BIND waits, and a call that only takes long breaks nothing.
func TestGSSCalls_secondReplyWaitsForDecode(t *testing.T) {
	t.Parallel()

	for name, wait := range bindWaits {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := startStuckBind(t, t.Context(), wait.peer, DefaultHandshakeTimeout)
				peer, call := s.peer, s.call
				time.Sleep(wait.within - time.Nanosecond)
				call.expectAlone(t)

				call.finish(nil)
				s.expectReply(wait.reply)
				if wait.peer {
					require.Equal(t, stuckData, string(receive(t, peer, len(stuckData))))
					require.NoError(t, s.raw.CloseWrite())
					require.NoError(t, peer.CloseWrite())
					require.Empty(t, s.expectBothClosed(s.raw, peer), "onError was called")
					return
				}
				s.expectOneError(os.ErrDeadlineExceeded) // the one of BindTimeout
			})
		})
	}
}

// If Decode hangs while BIND waits for its peer, and then the peer arrives or BindTimeout expires, the second reply waits
// for Decode no longer than the limit for sending this reply:
//   - HandshakeTimeout after the peer has arrived,
//   - 10 seconds after BindTimeout has expired, also if HandshakeTimeout is turned off, see
//     TestRefusalReply_takes10SecondsAtMost.
//
// When this limit expires or the context of HandleContext ends, Handle returns at once, the client has got no second
// reply, and its connection, the one of the peer and the listener are closed. The last error that onError gets matches
// os.ErrDeadlineExceeded or the error of the context. After BindTimeout it is the second one, the first is that of
// BindTimeout.
// Reason: the exclusion must not take the end of the session away. Without the 10 seconds Handle would never return if
// HandshakeTimeout is turned off.
// Source: owner in issue #41, the 10 seconds owner in issue #43.
//
// When Decode returns after this, with data or an error, onError is not called again, the library does not panic, and all
// goroutines of the session end.
// Reason: see TestGSSCalls_hangingMethodKeepsNoSession.
func TestGSSCalls_hangingDecodeKeepsNoBind(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		peer             bool // the peer arrives, otherwise BindTimeout expires
		handshakeTimeout time.Duration
		after            time.Duration // how long the second reply waits
		want             []error
	}{
		"peer arrives, HandshakeTimeout": {
			true, DefaultHandshakeTimeout, DefaultHandshakeTimeout, []error{os.ErrDeadlineExceeded}},
		"peer arrives, end of context": {true, DefaultHandshakeTimeout, time.Second, []error{context.Canceled}},
		"BindTimeout expires": {
			false, DefaultHandshakeTimeout, limitOfRefusal, []error{os.ErrDeadlineExceeded, os.ErrDeadlineExceeded}},
		"BindTimeout expires, no HandshakeTimeout": {
			false, 0, limitOfRefusal, []error{os.ErrDeadlineExceeded, os.ErrDeadlineExceeded}},
		"BindTimeout expires, negative HandshakeTimeout": {
			false, -1, limitOfRefusal, []error{os.ErrDeadlineExceeded, os.ErrDeadlineExceeded}},
		"BindTimeout expires, end of context": {
			false, DefaultHandshakeTimeout, time.Second, []error{os.ErrDeadlineExceeded, context.Canceled}},
	}

	for name, tt := range tests {
		for resultName, result := range stuckResults {
			t.Run(name+", "+resultName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					s := startStuckBind(t, ctx, tt.peer, tt.handshakeTimeout)
					if errors.Is(tt.want[len(tt.want)-1], context.Canceled) {
						time.AfterFunc(tt.after, cancel)
					}
					// The client reads all the time, so nothing that the proxy sends can be lost.
					rest := make(chan []byte, 1)
					_ = s.raw.SetReadDeadline(time.Time{})
					go func() {
						got, _ := io.ReadAll(s.raw)
						rest <- got
					}()

					expectAfter(t, tt.after, func() {
						errs := s.expectReturn()
						require.Len(t, errs, len(tt.want), "calls of onError")
						for i, want := range tt.want {
							require.ErrorIs(t, errs[i], want)
						}
					})
					require.True(t, s.raw.other.isClosed(), "the client connection is still open")
					require.True(t, isClosed(s.listener.closed), "the BIND listener is still open")
					if s.peer != nil {
						require.True(t, s.peer.other.isClosed(), "the connection to the peer is still open")
					}
					s.call.expectQuietEnd(t, s.session, result)
					require.Empty(t, <-rest, "the client got a second reply")
				})
			})
		}
	}
}

// A method that hangs in one session does not delay another session of the same handler whose implementation is an object
// of its own: the other session relays data in both directions and ends as usual.
// Reason: the exclusion belongs to a session, not to the package or the handler.
func TestGSSCalls_sessionsDoNotWaitForEachOther(t *testing.T) {
	t.Parallel()

	for _, stuckMethod := range []string{"Decode", "Encode"} {
		t.Run(stuckMethod+" hangs", func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				gssapi, call := newStuckGSSAPI(t, stuckMethod)
				ctrl := gomock.NewController(t)
				operations, functions := NewMockOperations(ctrl), NewMockAuthFunctions(ctrl)
				hungRemote, hungProxy := newMemoryConn(t, namedPeer, nil)
				freeRemote, freeProxy := newMemoryConn(t, namedPeer, nil)
				gomock.InOrder(
					functions.EXPECT().GSSAPI().Return(gssapi, nil),
					operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(hungProxy, nil),
					functions.EXPECT().GSSAPI().Return(maskGSSAPI{}, nil),
					operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(freeProxy, nil),
				)
				svc := &SOCKS5{
					auth:    map[authMethod]authHandler{typeGSSAPI: &gssapiAuth{gssapi: functions.GSSAPI}},
					connect: operations.Connect,
				}

				hung := startGSSSession(t, svc.Handle)
				hung.reach(connect)
				stuck, _ := stuckEnds(stuckMethod, hung.client, hungRemote)
				sendText(t, stuck, stuckData)
				call.expectBegun(t)

				expectAfter(t, 0, func() {
					free := startGSSSession(t, svc.Handle)
					free.reach(connect)
					passOn(t, free.client.(endingConn), freeRemote, pattern(100_000))
					passOn(t, freeRemote, free.client.(endingConn), pattern(100_000))
					require.Empty(t, free.expectBothClosed(free.raw, freeRemote), "onError was called")
				})
				require.False(t, isClosed(hung.done), "the session whose method hangs has ended")
			})
		})
	}
}
