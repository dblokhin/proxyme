package proxyme

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Requirements for the choice of the authentication method: the server decides which of the offered methods is used.
// Its order is fixed, from the strongest method to none: GSSAPI (1), username and password (2), no authentication (0).
// The first one that is enabled in Options and offered by the client is used, and there is no second try with another one.
//
// Source of all of them: chosen by the agents in issue #20.
//
// Each session runs in a bubble of testing/synctest over connections in memory. All tests are meant to be run with -race.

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

// greet sends the greeting and checks that the proxy chooses the method.
func (c choice) greet(s *session, want authMethod) {
	s.t.Helper()
	msg := []byte{protoVersion, byte(len(c.offered))}
	for _, method := range c.offered {
		msg = append(msg, uint8(method))
	}
	s.run([]exchange{{msg, []byte{protoVersion, uint8(want)}}})
}

// choiceMocks are the functions of Options that such a session may use, and the remote server.
type choiceMocks struct {
	auth       *MockAuthFunctions
	operations *MockOperations
	remote     *memoryConn // nil if Connect must not be called
}

// handler returns a handler with the enabled methods.
func (ms choiceMocks) handler(t *testing.T, enabled []authMethod) *SOCKS5 {
	t.Helper()
	opts := Options{AllowNoAuth: slices.Contains(enabled, typeNoAuth)}
	if slices.Contains(enabled, typeLogin) {
		opts.Authenticate = ms.auth.Authenticate
	}
	if slices.Contains(enabled, typeGSSAPI) {
		opts.GSSAPI = ms.auth.GSSAPI
	}
	auth, err := getAuthHandlers(opts)
	require.NoError(t, err)
	return &SOCKS5{
		auth:             auth,
		connect:          ms.operations.Connect,
		handshakeTimeout: DefaultHandshakeTimeout,
		idleTimeout:      DefaultIdleTimeout,
	}
}

// expectNoFurtherAuth makes every call of a function that is not expected so far fail the test, see expectNoFurtherCall.
func expectNoFurtherAuth(t *testing.T, auth *MockAuthFunctions) {
	t.Helper()
	auth.EXPECT().Authenticate(gomock.Any(), gomock.Any()).MaxTimes(1).DoAndReturn(func([]byte, []byte) error {
		t.Error("Authenticate was called, although it must not be")
		return errors.New("refused by the test")
	})
	auth.EXPECT().GSSAPI().MaxTimes(1).DoAndReturn(func() (GSSAPI, error) {
		t.Error("GSSAPI was called, although it must not be")
		return nil, errors.New("refused by the test")
	})
}

// admits returns the mocks for a client that the method lets in: of the functions that authenticate, only the one of
// this method is called, and then Connect.
func admits(t *testing.T, method authMethod) choiceMocks {
	t.Helper()
	ms := choiceMocks{auth: NewMockAuthFunctions(gomock.NewController(t))}
	ms.operations, ms.remote = reaching(t, connect, nil)
	switch method {
	case typeLogin:
		ms.auth.EXPECT().Authenticate(gomock.Any(), gomock.Any()).DoAndReturn(func(user, pass []byte) error {
			assert.Equal(t, "user:pass", string(user)+":"+string(pass))
			return nil
		})
	case typeGSSAPI:
		ms.auth.EXPECT().GSSAPI().Return(maskGSSAPI{}, nil)
	}
	expectNoFurtherAuth(t, ms.auth)
	return ms
}

// expectAccess checks that the proxy chooses the method and that after the login CONNECT works.
func (c choice) expectAccess(t *testing.T, method authMethod) {
	t.Helper()
	ms := admits(t, method)
	svc := ms.handler(t, c.enabled)

	s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
	c.greet(s, method)
	s.run(loginBy[method].exchanges[1:]) // without the greeting
	if loginBy[method].gss {
		s.client = &gssClient{Conn: s.client}
	}
	s.reach(connect)
	expectRelayed(t, s.client, ms.remote)
	expectRelayed(t, ms.remote, s.client)
}

// If the client offers several enabled methods, the reply names the first of them in the order of the server, and the
// session goes on with this method: only its function of Options is called, and after the login CONNECT works. The order
// in the client's list does not matter, nor do repeated methods, methods that are not enabled and unknown ones.
// Example: AllowNoAuth and Authenticate are set. The client offers 05 02 00 02, and the reply is 05 02.
// Reason: the operator of the server decides about access, not the client. Many clients name no authentication first,
// even if they have credentials.
func TestAuthChoice_serverDecides(t *testing.T) {
	t.Parallel()
	const unknown1, unknown2 authMethod = 3, 0x80

	offers := [][]authMethod{
		{0, 1}, {1, 0}, {0, 2}, {2, 0}, {1, 2}, {2, 1},
		{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0},
		{0, 0, 2}, {0, 2, 0, 2}, {2, 2, 1}, {0, 0, 1, 2, 1, 0}, // repeated
		{unknown2, 0, unknown1, 2}, {0, unknown1, 2, 1, unknown2}, {2, unknown2, unknown1, 1}, // unknown
		append(slices.Repeat([]authMethod{0}, 254), 2), // the longest list
		append(slices.Repeat([]authMethod{2}, 254), 1),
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
				synctest.Test(t, func(t *testing.T) { c.expectAccess(t, common[0]) })
			})
		}
	}
}

// AllowNoAuth lets a client in without authentication also if other methods are enabled: if no authentication is the only
// enabled method that the client offers, the reply is 05 00, the command is executed, and neither Authenticate nor
// GSSAPI is called.
// Reason: the order only chooses among the offered methods, it does not turn AllowNoAuth off.
func TestAuthChoice_onlyNoAuthOffered(t *testing.T) {
	t.Parallel()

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
			synctest.Test(t, func(t *testing.T) { c.expectAccess(t, typeNoAuth) })
		})
	}
}

// If the chosen method refuses the client, the session ends, although the client has offered other enabled methods: it
// gets the refusal of this method and nothing else, no command is executed, no function of another method is called,
// and onError gets one error, the one of the function that has refused.
// Example: AllowNoAuth and Authenticate are set. The client offers 05 02 00 02 and sends a wrong password. It gets 01 FF
// and is not let in without authentication.
// Reason: with a second try the order would have no effect. RFC 1928 and RFC 1929 know none.
//
// If Options.GSSAPI returns an error, this is a refusal by GSSAPI, too: the client gets 01 FF at once after the reply
// 05 01, without having to send anything, and onError gets the returned error.
// Example: the key file of the server cannot be read.
// Reason: RFC 1961, 3.8, demands the message for a refusal "for any reason". Without it the client sees only a broken
// connection.
// Source: the owner agreed to it in issue #29.
func TestAuthChoice_refusalIsFinal(t *testing.T) {
	t.Parallel()

	type args struct {
		method  authMethod
		message []byte // what the client sends after the greeting, nil if it is refused without any message
		choices []choice
	}
	errRefused := errors.New("refused by the test")
	token := gssMessage(gssAuthentication, []byte("token"))
	gssChoices := []choice{
		{enabled: []authMethod{0, 1}, offered: []authMethod{0, 1}},
		{enabled: []authMethod{1, 2}, offered: []authMethod{1, 2}},
		{enabled: []authMethod{0, 1, 2}, offered: []authMethod{0, 2, 1}},
		{enabled: []authMethod{0, 1, 2}, offered: []authMethod{1, 2, 0}},
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T) choiceMocks
	}{
		"wrong password": {
			args: args{typeLogin, credentials("user", "wrong"), []choice{
				{enabled: []authMethod{0, 2}, offered: []authMethod{0, 2}},
				{enabled: []authMethod{0, 2}, offered: []authMethod{2, 0}},
				{enabled: []authMethod{0, 1, 2}, offered: []authMethod{0, 2}},
			}},
			setupMocks: func(t *testing.T) choiceMocks {
				ms := choiceMocks{auth: NewMockAuthFunctions(gomock.NewController(t)), operations: uncalled(t)}
				ms.auth.EXPECT().Authenticate(gomock.Any(), gomock.Any()).Return(errRefused)
				return ms
			},
		},
		"GSSAPI refuses the token": {
			args: args{typeGSSAPI, token, gssChoices},
			setupMocks: func(t *testing.T) choiceMocks {
				ctrl := gomock.NewController(t)
				ms, gssapi := choiceMocks{auth: NewMockAuthFunctions(ctrl), operations: uncalled(t)}, NewMockGSSAPI(ctrl)
				ms.auth.EXPECT().GSSAPI().Return(gssapi, nil)
				gssapi.EXPECT().AcceptContext(gomock.Any()).Return(false, nil, errRefused)
				return ms
			},
		},
		"GSSAPI is not available": {
			args: args{typeGSSAPI, nil, gssChoices},
			setupMocks: func(t *testing.T) choiceMocks {
				ms := choiceMocks{auth: NewMockAuthFunctions(gomock.NewController(t)), operations: uncalled(t)}
				ms.auth.EXPECT().GSSAPI().Return(nil, errRefused)
				return ms
			},
		},
	}

	for name, tt := range tests {
		for _, c := range tt.args.choices {
			t.Run(name+", "+c.String(), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					ms := tt.setupMocks(t)
					expectNoFurtherAuth(t, ms.auth)
					svc := ms.handler(t, c.enabled)

					s := startMemorySession(t, thenClose(svc), clientKinds[0].wrap)
					c.greet(s, tt.args.method)
					if tt.args.message != nil {
						s.send(tt.args.message...)
					}
					expectAfter(t, 0, func() { require.Equal(t, []byte{1, 0xff}, s.receive(2), "the refusal") })
					// The client insists, in case the session goes on.
					require.Empty(t, s.sendRest(commandTo(connect, localPeer)), "the client got more than the refusal")
					s.expectOneError(errRefused)
				})
			})
		}
	}
}
