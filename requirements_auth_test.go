package proxyme

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"testing"
)

// Requirements for the choice of the authentication method: the server decides which of the offered methods is used.
// Its order is fixed, from the strongest method to none: GSSAPI (1), username and password (2), no authentication (0).
// The first one that is enabled in Options and offered by the client is used, and there is no second try with another one.
//
// Source of all of them: chosen by the agents in issue #20.

// loginBy gives for each method the messages of a client that authenticates by it.
var loginBy = map[authMethod]login{
	typeNoAuth: noLogin,
	typeLogin:  passwordLogin,
	typeGSSAPI: gssLogin,
}

// choice describes a server and a client that have several methods.
type choice struct {
	enabled, offered []authMethod
}

func (c choice) String() string {
	if n := len(c.offered); n > 10 {
		return fmt.Sprintf("enabled %d, offered %d methods, the last one is %d", c.enabled, n, c.offered[n-1])
	}
	return fmt.Sprintf("enabled %d, offered %d", c.enabled, c.offered)
}

// common gives the methods that are enabled and offered, in the order of the server.
func (c choice) common() (res []authMethod) {
	for _, method := range []authMethod{typeGSSAPI, typeLogin, typeNoAuth} {
		if slices.Contains(c.enabled, method) && slices.Contains(c.offered, method) {
			res = append(res, method)
		}
	}
	return res
}

// choosing is a session of such a client. It records which functions of Options the proxy calls.
type choosing struct {
	*session
	mu    sync.Mutex
	calls []string
}

func (s *choosing) record(call string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, call)
}

func (s *choosing) expectCalls(want ...string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Equal(s.calls, want) {
		s.t.Errorf("the proxy has called %q of Options, want %q", s.calls, want)
	}
}

// start sends the greeting and checks that the proxy chooses the method. Only the enabled ones of Authenticate and GSSAPI
// in opts are used.
func (c choice) start(t *testing.T, opts Options, want authMethod) *choosing {
	t.Helper()
	s := &choosing{}
	used := Options{
		AllowNoAuth: slices.Contains(c.enabled, typeNoAuth),
		Connect: func(_ int, addr []byte, port int) (net.Conn, error) {
			s.record("Connect")
			return net.DialTCP("tcp", nil, &net.TCPAddr{IP: addr, Port: port})
		},
	}
	if slices.Contains(c.enabled, typeLogin) {
		used.Authenticate = func(user, pass []byte) error {
			s.record("Authenticate")
			return opts.Authenticate(user, pass)
		}
	}
	if slices.Contains(c.enabled, typeGSSAPI) {
		used.GSSAPI = func() (GSSAPI, error) {
			s.record("GSSAPI")
			return opts.GSSAPI()
		}
	}
	socks5, err := New(used)
	if err != nil {
		t.Fatalf("new: %v", err)
	}

	s.session = startSession(t, socks5.Handle, clientKinds[0].wrap)
	msg := []byte{protoVersion, byte(len(c.offered))}
	for _, method := range c.offered {
		msg = append(msg, uint8(method))
	}
	s.send(msg...)
	if got := s.receive(2); !bytes.Equal(got, []byte{protoVersion, uint8(want)}) {
		t.Fatalf("reply to the greeting: %v, want the method %d", got, want)
	}
	return s
}

// expectAccess authenticates the client by the chosen method and checks that its CONNECT works.
func (s *choosing) expectAccess(method authMethod) {
	s.t.Helper()
	s.run(loginBy[method].exchanges[1:]) // without the greeting
	if loginBy[method].gss {
		s.client = &gssClient{Conn: s.client}
	}
	remote := s.relay(connect)
	expectRelayed(s.t, s.client, remote)
	expectRelayed(s.t, remote, s.client)
}

// If the client offers several enabled methods, the reply names the first of them in the order of the server, and the
// session goes on with this method: only its function of Options is called, and after the login CONNECT works. The order
// in the client's list does not matter, nor do repeated methods, methods that are not enabled and unknown ones.
// Example: AllowNoAuth and Authenticate are set. The client offers 05 02 00 02, and the reply is 05 02.
// Reason: the operator of the server decides about access, not the client. Many clients name no authentication first,
// even if they have credentials.
func TestAuthChoice_serverDecides(t *testing.T) {
	const unknown1, unknown2 authMethod = 3, 0x80

	offers := [][]authMethod{
		{0, 1}, {1, 0}, {0, 2}, {2, 0}, {1, 2}, {2, 1},
		{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0},
		{0, 0, 2}, {0, 2, 0, 2}, {2, 2, 1}, {0, 0, 1, 2, 1, 0}, // repeated
		{unknown2, 0, unknown1, 2}, {0, unknown1, 2, 1, unknown2}, {2, unknown2, unknown1, 1}, // unknown
		append(slices.Repeat([]authMethod{0}, 254), 2), // the longest list
		append(slices.Repeat([]authMethod{2}, 254), 1),
	}
	calls := map[authMethod][]string{
		typeNoAuth: {"Connect"},
		typeLogin:  {"Authenticate", "Connect"},
		typeGSSAPI: {"GSSAPI", "Connect"},
	}

	for _, enabled := range [][]authMethod{{0, 1}, {0, 2}, {1, 2}, {0, 1, 2}} {
		for _, offered := range offers {
			c := choice{enabled, offered}
			common := c.common()
			if len(common) < 2 {
				continue // nothing to choose
			}
			t.Run(c.String(), func(t *testing.T) {
				t.Parallel()
				s := c.start(t, loginOptions(), common[0])
				s.expectAccess(common[0])
				s.expectCalls(calls[common[0]]...)
			})
		}
	}
}

// AllowNoAuth lets a client in without authentication also if other methods are enabled: if no authentication is the only
// enabled method that the client offers, the reply is 05 00, the command is executed, and neither Authenticate nor
// GSSAPI is called.
// Reason: the order only chooses among the offered methods, it does not turn AllowNoAuth off.
func TestAuthChoice_onlyNoAuthOffered(t *testing.T) {
	for _, c := range []choice{
		{enabled: []authMethod{0, 2}, offered: []authMethod{0}},
		{enabled: []authMethod{0, 1}, offered: []authMethod{0}},
		{enabled: []authMethod{0, 1, 2}, offered: []authMethod{0}},
		{enabled: []authMethod{0, 1, 2}, offered: []authMethod{0, 0}},
		{enabled: []authMethod{0, 1, 2}, offered: []authMethod{0x80, 0, 3}}, // unknown ones
		{enabled: []authMethod{0, 2}, offered: []authMethod{1, 0}},          // one that is not enabled
		{enabled: []authMethod{0, 1}, offered: []authMethod{2, 0}},
	} {
		t.Run(c.String(), func(t *testing.T) {
			t.Parallel()
			s := c.start(t, loginOptions(), typeNoAuth)
			s.expectAccess(typeNoAuth)
			s.expectCalls("Connect")
		})
	}
}

// If the chosen method refuses the client, the session ends, although the client has offered other enabled methods: it
// gets the refusal of this method and nothing else, no command is executed, no function of another method is called,
// and onError gets one error, the one of the function that has refused.
// Example: AllowNoAuth and Authenticate are set. The client offers 05 02 00 02 and sends a wrong password. It gets 01 FF
// and is not let in without authentication.
// Reason: with a second try the order would have no effect. RFC 1928 and RFC 1929 know none.
func TestAuthChoice_refusalIsFinal(t *testing.T) {
	errRefused := errors.New("refused by the test")
	token := gssMessage(gssAuthentication, []byte("token"))

	refuse := Options{
		Authenticate: func([]byte, []byte) error { return errRefused },
		GSSAPI: func() (GSSAPI, error) {
			return &scriptedGSSAPI{answers: []contextAnswer{{err: errRefused}}}, nil
		},
	}
	// Without an implementation of GSSAPI the client gets no refusal of its own.
	refuseAtOnce := Options{
		Authenticate: refuse.Authenticate,
		GSSAPI:       func() (GSSAPI, error) { return nil, errRefused },
	}

	gssChoices := []choice{
		{enabled: []authMethod{0, 1}, offered: []authMethod{0, 1}},
		{enabled: []authMethod{1, 2}, offered: []authMethod{1, 2}},
		{enabled: []authMethod{0, 1, 2}, offered: []authMethod{0, 2, 1}},
		{enabled: []authMethod{0, 1, 2}, offered: []authMethod{1, 2, 0}},
	}

	tests := []struct {
		name    string
		opts    Options
		method  authMethod
		call    string
		refused []exchange
		choices []choice
	}{
		{"wrong password", refuse, typeLogin, "Authenticate",
			[]exchange{{credentials("user", "wrong"), []byte{1, 0xff}}},
			[]choice{
				{enabled: []authMethod{0, 2}, offered: []authMethod{0, 2}},
				{enabled: []authMethod{0, 2}, offered: []authMethod{2, 0}},
				{enabled: []authMethod{0, 1, 2}, offered: []authMethod{0, 2}},
			}},
		{"GSSAPI refuses the token", refuse, typeGSSAPI, "GSSAPI",
			[]exchange{{token, []byte{1, 0xff}}}, gssChoices},
		{"GSSAPI is not available", refuseAtOnce, typeGSSAPI, "GSSAPI", nil, gssChoices},
	}
	for _, tt := range tests {
		for _, c := range tt.choices {
			t.Run(tt.name+", "+c.String(), func(t *testing.T) {
				t.Parallel()
				s := c.start(t, tt.opts, tt.method)
				s.run(tt.refused)
				s.send(commandTo(connect, localPeer)...) // insists, in case the session goes on

				s.expectOneError(errRefused)
				s.expectNoFurtherReply()
				s.expectCalls(tt.call)
			})
		}
	}
}
