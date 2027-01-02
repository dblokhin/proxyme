package proxyme

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"time"
)

// Requirements for the authentication by GSSAPI: a client is authenticated only when AcceptContext has returned
// complete=true. The output token says nothing about this, it is only what the client gets.
//
// The signature of AcceptContext has room for contradictions, such as "not complete" without a token. Only complete
// decides in all of them, because a mistake here would let a client in without authentication.
//
// Source of all of them: chosen by the agents in issue #13, on the basis of RFC 1961, sections 3.6 and 3.8.

// contextAnswer is what one call of AcceptContext returns.
type contextAnswer struct {
	complete bool
	token    []byte
	err      error
}

func (a contextAnswer) String() string {
	token := fmt.Sprintf("%q", a.token)
	if a.token == nil {
		token = "nil"
	}
	return fmt.Sprintf("(%t, %s, %v)", a.complete, token, a.err)
}

var errUnexpectedCall = errors.New("AcceptContext is called too often")

// scriptedGSSAPI gives the answers one after another and records how the library uses the implementation. After the
// authentication it works as maskGSSAPI.
type scriptedGSSAPI struct {
	maskGSSAPI
	answers []contextAnswer

	mu     sync.Mutex
	tokens []string // what the calls of AcceptContext have got
	later  []string // other calls, which only an authenticated client may cause
}

func (g *scriptedGSSAPI) AcceptContext(token []byte) (bool, []byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tokens = append(g.tokens, string(token))
	if len(g.tokens) > len(g.answers) {
		return false, nil, errUnexpectedCall
	}
	answer := g.answers[len(g.tokens)-1]
	return answer.complete, answer.token, answer.err
}

func (g *scriptedGSSAPI) record(call string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.later = append(g.later, call)
}

func (g *scriptedGSSAPI) AcceptProtectionLevel(level byte) (byte, error) {
	g.record("AcceptProtectionLevel")
	return g.maskGSSAPI.AcceptProtectionLevel(level)
}

func (g *scriptedGSSAPI) Encode(data []byte) ([]byte, error) {
	g.record("Encode")
	return g.maskGSSAPI.Encode(data)
}

func (g *scriptedGSSAPI) Decode(token []byte) ([]byte, error) {
	g.record("Decode")
	return g.maskGSSAPI.Decode(token)
}

// connect is for Options.Connect. Its error shows in the reply to the command.
func (g *scriptedGSSAPI) connect(int, []byte, int) (net.Conn, error) {
	g.record("Connect")
	return nil, ErrHostUnreachable
}

// expectTokens checks that AcceptContext has been called once for each of the tokens, in this order.
func (g *scriptedGSSAPI) expectTokens(t *testing.T, want []string) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if !slices.Equal(g.tokens, want) {
		t.Errorf("AcceptContext got the tokens %q, want %q", g.tokens, want)
	}
}

// expectNoAccess checks that the client has not got beyond the authentication.
func (g *scriptedGSSAPI) expectNoAccess(t *testing.T) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.later) > 0 {
		t.Errorf("calls for a client that is not authenticated: %v", g.later)
	}
}

// contextSession is a session whose client authenticates by GSSAPI in steps.
type contextSession struct {
	*session
	gssapi *scriptedGSSAPI
	proxy  *net.TCPConn // the proxy's end
	sent   []string     // the tokens of the client
}

// startContext starts a session and agrees on GSSAPI.
func startContext(t *testing.T, answers ...contextAnswer) *contextSession {
	t.Helper()
	s := &contextSession{gssapi: &scriptedGSSAPI{answers: answers}}
	socks5 := newSOCKS5(t, Options{
		GSSAPI:  func() (GSSAPI, error) { return s.gssapi, nil },
		Connect: s.gssapi.connect,
	})
	s.session = startSession(t, socks5.Handle, func(c net.Conn) io.ReadWriteCloser {
		s.proxy = c.(*net.TCPConn)
		return c
	})
	s.chooseGSSAPI()
	return s
}

func (s *session) chooseGSSAPI() {
	s.t.Helper()
	s.send(protoVersion, 1, uint8(typeGSSAPI))
	if got := s.receive(2); !bytes.Equal(got, []byte{protoVersion, uint8(typeGSSAPI)}) {
		s.t.Fatalf("reply to the greeting: %v", got)
	}
}

// sendToken sends an authentication message with a token that differs from all earlier ones, also in its length.
func (s *contextSession) sendToken() {
	s.t.Helper()
	token := fmt.Sprintf("t%d", len(s.sent)+1)
	if len(s.sent)%2 == 0 {
		token += " of the client"
	}
	s.sent = append(s.sent, token)
	s.send(gssMessage(gssAuthentication, []byte(token))...)
}

// exchange sends a token and checks that the client gets exactly the output token in an authentication message.
func (s *contextSession) exchange(answer contextAnswer) {
	s.t.Helper()
	s.sendToken()
	want := gssMessage(gssAuthentication, answer.token)
	if got := s.receive(len(want)); !bytes.Equal(got, want) {
		s.t.Fatalf("round %d: the client got %q, want %q", len(s.sent), got, want)
	}
}

// sendProtectionAndCommand sends everything that an authenticated client sends next, without waiting for answers.
func (s *contextSession) sendProtectionAndCommand() {
	s.t.Helper()
	s.send(gssMessage(gssProtection, mask([]byte{1}))...)
	s.sendGSSCommand(commandTo(connect, localPeer))
}

// The answers that do not finish the authentication.
var (
	unfinishedNil   = contextAnswer{}
	unfinishedEmpty = contextAnswer{token: []byte{}}
	unfinishedToken = contextAnswer{token: []byte("challenge")}
)

// While AcceptContext returns complete=false, the client gets the output token, and its next token goes to another call
// of AcceptContext, for any number of rounds. If there is no output token, nil or empty, the client gets
// an authentication message with a token of length zero, and the exchange goes on all the same.
// When AcceptContext returns complete=true, in the first round or a later one, the client gets the output token
// or a token of length zero, AcceptContext is not called again, and the session goes on with the protection level and
// the command.
// Reason: RFC 1961, 3.6. An implementation that needs a further token does not always have something to say to the client.
func TestGSSAuth_goesOnUntilComplete(t *testing.T) {
	var (
		finishedNil   = contextAnswer{complete: true}
		finishedEmpty = contextAnswer{complete: true, token: []byte{}}
		finishedToken = contextAnswer{complete: true, token: []byte("ok")}
	)

	var many []contextAnswer
	for range 100 {
		many = append(many, unfinishedToken, unfinishedNil)
	}

	tests := []struct {
		name    string
		answers []contextAnswer
	}{
		{"complete at once, token", []contextAnswer{finishedToken}},
		{"complete at once, nil", []contextAnswer{finishedNil}},
		{"complete at once, empty token", []contextAnswer{finishedEmpty}},
		{"nil, then complete", []contextAnswer{unfinishedNil, finishedToken}},
		{"empty token, then complete", []contextAnswer{unfinishedEmpty, finishedToken}},
		{"token, then complete", []contextAnswer{unfinishedToken, finishedToken}},
		{"nil, then complete with nil", []contextAnswer{unfinishedNil, finishedNil}},
		{"token, then complete with nil", []contextAnswer{unfinishedToken, finishedNil}},
		{"token, then complete with empty token", []contextAnswer{unfinishedToken, finishedEmpty}},
		{"nil twice, then complete", []contextAnswer{unfinishedNil, unfinishedNil, finishedToken}},
		{"200 rounds, then complete", append(many, finishedToken)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := startContext(t, tt.answers...)
			for _, answer := range tt.answers {
				s.exchange(answer)
			}
			s.gssapi.expectNoAccess(t)

			s.send(gssMessage(gssProtection, mask([]byte{1}))...)
			if got := s.receiveGSS(gssProtection, 1); !bytes.Equal(got, []byte{1}) {
				t.Fatalf("agreed protection level %v, want 1", got)
			}
			s.sendGSSCommand(commandTo(connect, localPeer))
			if got := s.receiveGSS(gssEncapsulation, 10); got[1] != uint8(hostUnreachable) {
				t.Fatalf("reply to the command: %v, want the status of Connect, %d", got, hostUnreachable)
			}
			s.expectOneError(ErrHostUnreachable)
			s.gssapi.expectTokens(t, s.sent)
		})
	}
}

// After complete=true AcceptContext is not called again, also if the client sends a further authentication message.
// Reason: RFC 1961, 3.6. The context is established, and the implementation does not expect another token for it.
func TestGSSAuth_noCallAfterComplete(t *testing.T) {
	s := startContext(t, contextAnswer{complete: true})
	s.exchange(contextAnswer{complete: true})
	accepted := slices.Clone(s.sent)

	s.sendToken()
	if err := s.client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	s.expectReturn()
	s.gssapi.expectTokens(t, accepted)
}

// A client that sends the message about the protection level before AcceptContext has returned complete=true is not let
// in: the session ends with exactly one error in onError, no other method of GSSAPI and no Connect is called. Whether
// the last answer had a token does not matter.
// Reason: a client that is not authenticated gets no access.
func TestGSSAuth_noAccessBeforeComplete(t *testing.T) {
	tests := []struct {
		name    string
		answers []contextAnswer
	}{
		{"no round", nil},
		{"token", []contextAnswer{unfinishedToken}},
		{"nil", []contextAnswer{unfinishedNil}},
		{"empty token", []contextAnswer{unfinishedEmpty}},
		{"token, then nil", []contextAnswer{unfinishedToken, unfinishedNil}},
		{"nil, then token", []contextAnswer{unfinishedNil, unfinishedToken}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := startContext(t, tt.answers...)
			for _, answer := range tt.answers {
				s.exchange(answer)
			}
			s.send(gssMessage(gssProtection, mask([]byte{1}))...)
			s.sendProtectionAndCommand() // insists, in case the first message has only ended the authentication

			if errs := s.expectReturn(); len(errs) != 1 || errs[0] == nil {
				t.Errorf("onError got %q, want one error", errs)
			}
			s.gssapi.expectNoAccess(t)
			s.gssapi.expectTokens(t, s.sent)
		})
	}
}

// If AcceptContext returns an error, in the first round or a later one, the client gets X'01' X'FF' and nothing else,
// the session ends with exactly one error in onError, which matches the returned one, and no command is carried out.
// The other results of this call are ignored, also complete=true.
// Reason: RFC 1961, 3.8. An implementation that reports an error has not authenticated the client, whatever it returns
// with it.
func TestGSSAuth_errorRefusesClient(t *testing.T) {
	errRefused := errors.New("refused by the implementation")

	for _, before := range [][]contextAnswer{nil, {unfinishedToken}, {unfinishedNil}} {
		for _, last := range []contextAnswer{
			{complete: false, token: nil, err: errRefused},
			{complete: false, token: []byte("secret"), err: errRefused},
			{complete: true, token: nil, err: errRefused},
			{complete: true, token: []byte("secret"), err: errRefused},
		} {
			t.Run(fmt.Sprintf("%v after %v", last, before), func(t *testing.T) {
				t.Parallel()
				s := startContext(t, append(slices.Clone(before), last)...)
				for _, answer := range before {
					s.exchange(answer)
				}
				s.sendToken()
				s.sendProtectionAndCommand()

				s.expectOneError(errRefused)
				if got, want := s.receiveRest(), []byte{1, 0xff}; !bytes.Equal(got, want) {
					t.Errorf("the client got %q, want %q", got, want)
				}
				s.gssapi.expectNoAccess(t)
				s.gssapi.expectTokens(t, s.sent)
			})
		}
	}
}

// receiveRest returns everything that the client still gets from a session that has ended. The connection belongs to
// the caller of Handle then, here to the test.
func (s *contextSession) receiveRest() []byte {
	s.t.Helper()
	if err := s.proxy.CloseWrite(); err != nil {
		s.t.Fatalf("close write: %v", err)
	}
	_ = s.client.SetReadDeadline(time.Now().Add(patience))
	data, err := io.ReadAll(s.client)
	if err != nil {
		s.t.Fatalf("read: %v", err)
	}
	return data
}

// neverComplete answers every token in the same way.
type neverComplete struct {
	maskGSSAPI
	token []byte
}

func (g neverComplete) AcceptContext([]byte) (bool, []byte, error) { return false, g.token, nil }

// If AcceptContext never returns complete=true, HandshakeTimeout ends the session, although the client keeps sending
// authentication messages and gets its answers: onError gets one error that matches os.ErrDeadlineExceeded, and
// the client connection is closed. The limit counts from the start of Handle, a further round does not extend it.
// Reason: the number of rounds has no limit of its own, so a client could hold the session forever.
func TestGSSAuth_handshakeTimeoutCoversAllRounds(t *testing.T) {
	for _, answer := range []contextAnswer{unfinishedToken, unfinishedNil} {
		t.Run(answer.String(), func(t *testing.T) {
			forEachClientKind(t, func(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser) {
				socks5 := newSOCKS5(t, Options{
					GSSAPI:           func() (GSSAPI, error) { return neverComplete{token: answer.token}, nil },
					HandshakeTimeout: shortLimit,
				})
				s := startSession(t, socks5.Handle, wrap)
				s.chooseGSSAPI()

				reply := make([]byte, len(gssMessage(gssAuthentication, answer.token)))
				for {
					if time.Since(s.start) > patience {
						t.Fatalf("the authentication still goes on %v after the start", patience)
					}
					_ = s.client.SetDeadline(time.Now().Add(patience))
					if _, err := s.client.Write(gssMessage(gssAuthentication, []byte("token"))); err != nil {
						break
					}
					if _, err := io.ReadFull(s.client, reply); err != nil {
						break
					}
					time.Sleep(shortLimit / 20)
				}

				s.expectOneError(os.ErrDeadlineExceeded)
				s.expectNotBefore(shortLimit)
				s.expectClosed()
			})
		})
	}
}
