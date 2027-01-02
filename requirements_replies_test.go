package proxyme

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// The tests of the address in the success replies to CONNECT and BIND. A reply can name an address only if it is
// a *net.TCPAddr with an IPv4 or IPv6 address, which has 4 or 16 bytes. Every other address is "unknown".
// A command fails for lack of an address only if its client cannot do without it.
// Source of all of them: issue #16. "Owner", "follows" and "chosen by the agents" in the comments refer to it.
//
// Each session of this file runs in a bubble of testing/synctest over connections in memory. All tests are meant to be
// run with -race.

// connectRequests are requests of CONNECT with each type of address.
var connectRequests = map[string][]byte{
	"IPv4": commandTo(connect, tcpAddr("10.1.2.3", 80)),
	"IPv6": append(append([]byte{protoVersion, uint8(connect), 0, uint8(ipv6)},
		net.ParseIP("2001:db8::1")...), 0, 80),
	"domain name": connectToDomain("example.com"),
}

// expectConnected starts a CONNECT whose connection to the remote server has the given local address, and checks that
// the client gets the reply, byte for byte, and nothing else of the proxy, that data is relayed in both directions up
// to its end, and that Handle then returns without a call of onError.
func expectConnected(t *testing.T, local net.Addr, request, reply []byte) {
	t.Helper()
	remote, proxy := newMemoryConn(t, tcpAddr("10.1.2.3", 80), local)
	operations := NewMockOperations(gomock.NewController(t))
	operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(proxy, nil)
	svc := &SOCKS5{
		auth:             map[authMethod]authHandler{typeNoAuth: &noAuth{}},
		connect:          operations.Connect,
		handshakeTimeout: DefaultHandshakeTimeout,
		idleTimeout:      DefaultIdleTimeout,
	}

	s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
	s.greet()
	s.send(request...)
	require.Equal(t, reply, s.receive(len(reply)))

	sent := make(chan error, 2)
	go func() { sent <- sendAndEnd(s.client.(endingConn), []byte("ping")) }()
	expectStream(t, remote, []byte("ping"))
	go func() { sent <- sendAndEnd(remote, []byte("pong")) }()
	expectStream(t, s.client, []byte("pong")) // a second reply would stand before it
	require.NoError(t, <-sent)
	require.NoError(t, <-sent)

	require.Empty(t, s.expectReturn(), "onError was called")
}

// CONNECT over a connection whose local address is unknown succeeds. The client gets exactly one reply, succeeded
// with the IPv4 address 0.0.0.0:0.
// Reason: Options.Connect may return a custom tunnel, which often has no TCP address. The client already has its
// connection, the address only informs it. Zeros are the usual way to say that there is none.
// Source: owner. That a *net.TCPAddr that is nil or has no valid IP is also unknown was chosen by the agents.
//
// The reply is the same whatever type of address the client has requested.
// Reason: the type of the request says nothing about the local address.
// Source: chosen by the agents.
//
// After this reply the session goes on like any other CONNECT: data is relayed in both directions, and onError is not
// called because of the address.
// Reason: the reply alone is of no use, and an unknown address is not an error of the session.
// Source: owner that the session does not fail, relaying follows, onError was chosen by the agents.
func TestConnect_unknownLocalAddress(t *testing.T) {
	t.Parallel()
	for _, local := range unknownAddrs {
		for name, request := range connectRequests {
			t.Run(local.name+", request with "+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					expectConnected(t, local.addr, request, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				})
			})
		}
	}
}

// CONNECT over a connection whose local address is known: the reply names its IP and port, an IPv4-mapped IPv6 address
// as IPv4. 0.0.0.0 and :: with a port are known addresses too. The type of the address in the request does not matter.
// Reason: clients may use this address.
// Source: follows.
func TestConnect_knownLocalAddress(t *testing.T) {
	t.Parallel()

	type args struct {
		local *net.TCPAddr
	}
	v6 := net.ParseIP("2001:db8::7")

	tests := map[string]struct {
		args  args
		reply []byte
	}{
		"IPv4": {args{&net.TCPAddr{IP: net.IPv4(192, 0, 2, 7).To4(), Port: 0x1234}},
			[]byte{5, 0, 0, 1, 192, 0, 2, 7, 0x12, 0x34}},
		"IPv4-mapped IPv6": {args{&net.TCPAddr{IP: net.IPv4(192, 0, 2, 7).To16(), Port: 0x1234}},
			[]byte{5, 0, 0, 1, 192, 0, 2, 7, 0x12, 0x34}},
		"IPv6": {args{&net.TCPAddr{IP: v6, Port: 0x1234}},
			append(append([]byte{5, 0, 0, 4}, v6...), 0x12, 0x34)},
		"0.0.0.0 with a port": {args{&net.TCPAddr{IP: net.IPv4zero.To4(), Port: 0x1234}},
			[]byte{5, 0, 0, 1, 0, 0, 0, 0, 0x12, 0x34}},
		":: with a port": {args{&net.TCPAddr{IP: net.IPv6zero, Port: 0x1234}},
			append(append([]byte{5, 0, 0, 4}, net.IPv6zero...), 0x12, 0x34)},
	}

	for name, tt := range tests {
		for requestName, request := range connectRequests {
			t.Run(name+", request with "+requestName, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) { expectConnected(t, tt.args.local, request, tt.reply) })
			})
		}
	}
}

// BIND whose listener has an unknown address fails: the only reply is X'01' (general failure), no peer is awaited,
// the listener is closed when Handle returns, and onError is called once.
// Reason: the first reply tells where the peer has to connect. Without this address nobody can tell it to the peer.
// Source: chosen by the agents.
func TestBind_unknownListenerAddress(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		operations *MockOperations
		peers      *peerListener // what is behind the listener
	}
	setupMocks := func(t *testing.T, local net.Addr) mockSet {
		ctrl := gomock.NewController(t)
		ms, listener := mockSet{NewMockOperations(ctrl), newPeerListener()}, NewMockListener(ctrl)
		ms.peers.connect(t, tcpAddr("10.1.2.3", 20)) // would be accepted at once
		ms.operations.EXPECT().Listen().Return(listener, nil)
		listener.EXPECT().Addr().MinTimes(1).Return(local)
		listener.EXPECT().Close().MinTimes(1).DoAndReturn(ms.peers.Close)
		listener.EXPECT().Accept().MaxTimes(1).DoAndReturn(func() (net.Conn, error) {
			t.Error("BIND waits for a peer")
			return ms.peers.Accept()
		})
		return ms
	}

	for _, local := range unknownAddrs {
		t.Run(local.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := setupMocks(t, local.addr)
				svc := &SOCKS5{
					auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect: ms.operations.Connect,
					listen:  ms.operations.Listen,
					resolve: ms.operations.Resolve,
				}

				s := startMemoryBind(t, svc.Handle, clientKinds[0].wrap, bindToIP(net.IPv4zero.To4()))
				s.expectReply(sockFailure)
				expectStream(t, s.client, nil)
				require.Len(t, s.expectReturn(), 1, "calls of onError")
				require.True(t, isClosed(ms.peers.closed), "the BIND listener is still open")
			})
		})
	}
}

// BIND to 0.0.0.0 or ::, which accepts any peer, fails if the address of the accepted peer is unknown: the second reply
// is X'01' (general failure), the connections of the peer and of the client are closed, and onError is called once.
// Reason: the client has turned the check of the peer off, so this reply is its only way to learn who has connected.
// Source: chosen by the agents.
func TestBind_unknownPeerAddress(t *testing.T) {
	t.Parallel()

	for name, anyIP := range map[string]net.IP{"0.0.0.0": net.IPv4zero.To4(), "::": net.IPv6zero} {
		for _, from := range unknownAddrs {
			t.Run(name+", "+from.name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					operations, listener := listening(t)
					svc := &SOCKS5{
						auth:    map[authMethod]authHandler{typeNoAuth: &noAuth{}},
						connect: operations.Connect,
						listen:  operations.Listen,
						resolve: operations.Resolve,
					}

					s := startMemoryBind(t, svc.Handle, clientKinds[0].wrap, bindToIP(anyIP))
					s.expectReply(succeeded)
					peer := listener.dial(t, from.addr)
					s.expectReply(sockFailure)
					expectStream(t, s.client, nil)
					expectDisconnected(t, "peer", peer)
					require.Len(t, s.expectReturn(), 1, "calls of onError")
				})
			})
		}
	}
}

// The tests of the replies to CONNECT when the default connect fails. They observe one session from outside: the client
// gets exactly one reply, with the status that fits the reason, and onError gets one error that names the reason.
// Source of all of them: issue #19. What determines the results is the list of errors and replies in the documentation
// of Options.Connect.

// expectConnectFails requests a CONNECT and checks the only reply and the only error.
func expectConnectFails(t *testing.T, svc *SOCKS5, request []byte, status commandStatus, reason error) {
	t.Helper()
	s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
	s.greet()
	s.send(request...)
	s.expectReply(status)
	expectStream(t, s.client, nil)
	s.expectOneError(reason)
}

// CONNECT to a domain name that cannot be resolved gets the reply X'04' (host unreachable), and onError gets an error
// that matches ErrHostUnreachable. It does not matter why there is no address: the name does not exist, the resolver
// fails or gives up by itself, or the name has a form that no host can have.
// Reason: the client learns that this host cannot be reached and not just that something has failed.
// Source: issue #19 for a failure of the DNS, the other cases follow: BIND treats every failure alike (issue #8).
//
// Where the resolver of the system can show it, the handler comes from New, because New chooses the default connect.
func TestConnect_unresolvableName(t *testing.T) {
	t.Parallel()

	type args struct {
		name     string        // default: one that only this test uses
		resolver *net.Resolver // default: the one of the system, which does not know the name
	}
	fails := func(failure error) *net.Resolver {
		return &net.Resolver{
			PreferGo: true,
			Dial:     func(context.Context, string, string) (net.Conn, error) { return nil, failure },
		}
	}
	tests := map[string]struct {
		args args
	}{
		"unknown name":                {args{}},
		"name without an address":     {args{resolver: resolverOf(func(string) dnsAnswer { return dnsAnswer{} })}},
		"resolver fails":              {args{resolver: fails(errors.New("no route to the name server"))}},
		"resolver gives up by itself": {args{resolver: fails(os.ErrDeadlineExceeded)}},
		"malformed name no[host":      {args{name: "no[host"}},
		"malformed name no host":      {args{name: "no host"}},
		"malformed name no:host":      {args{name: "no:host"}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				svc, err := New(Options{AllowNoAuth: true})
				require.NoError(t, err)
				if tt.args.resolver != nil {
					svc.connect = defaultConnect((&net.Dialer{Resolver: tt.args.resolver}).DialContext)
				}
				host := cmp.Or(tt.args.name, ownName(t, "no-such-host.example"))

				expectConnectFails(t, svc, connectToDomain(host), hostUnreachable, ErrHostUnreachable)
			})
		})
	}
}

// If the operating system fails to connect, the reply names the reason as far as SOCKS5 has a status for it:
//   - X'03' network unreachable, X'04' host unreachable, X'05' connection refused,
//   - X'06' (TTL expired) if the system gives the attempt up because nobody answers (ETIMEDOUT). This is the same reply
//     as for an expired ConnectTimeout, because the client sees the same: no answer in time.
//   - X'01' (general failure) for any other error that is not a timeout.
//
// onError gets an error that matches the corresponding one of package proxyme, or the one of the system for X'01'.
// Reason: the client can tell its user what is wrong or decide whether another attempt makes sense.
// Source: issue #19 for ETIMEDOUT, its status follows from issue #6. The other replies are as they were before.
func TestConnect_failureOfSystem(t *testing.T) {
	t.Parallel()

	type args struct {
		failure error
	}
	tests := map[string]struct {
		args   args
		status commandStatus
		reason error
	}{
		"network unreachable": {args{syscall.ENETUNREACH}, networkUnreachable, ErrNetworkUnreachable},
		"host unreachable":    {args{syscall.EHOSTUNREACH}, hostUnreachable, ErrHostUnreachable},
		"connection refused":  {args{syscall.ECONNREFUSED}, connectionRefused, ErrConnectionRefused},
		"timed out":           {args{syscall.ETIMEDOUT}, ttlExpired, ErrTTLExpired},
		"any other error":     {args{syscall.EACCES}, sockFailure, syscall.EACCES},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				svc := &SOCKS5{
					auth: map[authMethod]authHandler{typeNoAuth: &noAuth{}},
					connect: defaultConnect(func(context.Context, string, string) (net.Conn, error) {
						failure := os.NewSyscallError("connect", tt.args.failure)
						return nil, &net.OpError{Op: "dial", Net: "tcp", Err: failure}
					}),
				}

				expectConnectFails(t, svc, commandTo(connect, tcpAddr("192.0.2.1", 80)), tt.status, tt.reason)
			})
		})
	}
}

// The tests of the commands that the proxy refuses before it carries anything out. The rule for every command with the
// version 5: the client gets exactly one reply, with the first reason that applies in this order.
//  1. Can the command be read? Unknown address type: X'08'. Reserved byte that is not 0: X'01'.
//  2. Does the proxy offer it? UDP ASSOCIATE or unknown command: X'07'. BIND without Options.Listen: X'02'.
//  3. Is the destination possible? Empty domain name: X'04'. Port 0 in CONNECT: X'01'.
//
// A refused command has no effect: Options.Connect, Options.Listen and the resolver are not called, and Handle returns.
// The reply repeats the address and port of the command, or names 0.0.0.0:0 if the address type is unknown.
// All of it holds after every kind of authentication.
// Reason: a client learns why its command is refused and does not just lose its connection.
// Source of all of them: issues #17 and #18. "Owner", "follows" and "chosen by the agents" in the comments refer to them.
// That a refused command has no effect follows, the order and the address in the reply were chosen by the agents.
//
// Each session runs in a bubble of synctest over a connection in memory. Nothing in it waits for real time.

// unknownCommands are next to the known ones (1 to 3) and at the end of the range.
var unknownCommands = []commandType{0, 4, 255}

// destination is the end of a command and of a reply: type of the address, address and port.
func destination(addr address, port uint16) []byte {
	res := []byte{uint8(addr.addrType)}
	if addr.addrType == domainName {
		res = append(res, byte(len(addr.addr)))
	}
	return append(append(res, addr.addr...), byte(port>>8), byte(port))
}

var (
	emptyName = address{"empty domain name", domainName, nil}
	anyIPv4   = address{"0.0.0.0", ipv4, net.IPv4zero.To4()}
	anyIPv6   = address{"::", ipv6, net.IPv6zero}
)

// refusal is what the client and the program get from a session with one command.
type refusal struct {
	reply []byte // everything that the client got after the command, without GSSAPI
	errs  []error
}

// uncalled returns operations none of which may be called. A call fails the test and returns an error, so the session
// still comes to its end. Without an expectation gomock would end the goroutine of the session in the middle of the call.
func uncalled(t *testing.T) *MockOperations {
	t.Helper()
	operations := NewMockOperations(gomock.NewController(t))
	unwanted := func(name string) error {
		t.Errorf("%s was called for a refused command", name)
		return errors.New("refused by the test")
	}
	operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).MaxTimes(1).
		DoAndReturn(func(context.Context, int, []byte, int) (net.Conn, error) { return nil, unwanted("Connect") })
	operations.EXPECT().Listen().MaxTimes(1).
		DoAndReturn(func() (net.Listener, error) { return nil, unwanted("Listen") })
	operations.EXPECT().Resolve(gomock.Any(), gomock.Any()).MaxTimes(1).
		DoAndReturn(func(context.Context, string) ([]net.IP, error) { return nil, unwanted("the resolver") })
	return operations
}

// afterEachLogin runs the command in a session of its own after every kind of authentication. Each session gets its own
// handler from newHandler. The client keeps its connection open and waits for the end, which comes when Handle closes
// it.
func afterEachLogin(t *testing.T, command []byte, newHandler func(t *testing.T) *SOCKS5,
	check func(t *testing.T, got refusal)) {
	t.Helper()
	opts := loginOptions()
	opts.AllowNoAuth = true

	for _, login := range allLogins {
		t.Run(login.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				auth, err := getAuthHandlers(opts)
				require.NoError(t, err)
				socks5 := newHandler(t)
				socks5.auth = auth

				s := startUnbufferedSession(t, socks5.Handle, clientKinds[0].wrap)
				s.run(login.exchanges)

				go func() { _, _ = s.client.Write(login.pack(command)) }() // the proxy may leave a part of it unread
				var received []byte
				go func() { received, _ = io.ReadAll(s.client) }()
				synctest.Wait()

				select {
				case <-s.done:
				default:
					t.Fatal("Handle has not returned, although the client has sent its command")
				}
				check(t, refusal{unpackOne(t, login, received), s.expectReturn()})
			})
		})
	}
}

// unpackOne takes the data out of the only GSSAPI message, if the login uses them.
func unpackOne(t *testing.T, login login, data []byte) []byte {
	t.Helper()
	if !login.gss || len(data) == 0 {
		return data
	}
	require.Greater(t, len(data), gssHeadSize)
	payload := mask(data[gssHeadSize:])
	require.Equal(t, login.pack(payload), data, "want exactly one GSSAPI message")
	return payload
}

// A command with an unknown address type gets the only reply X'08' (address type not supported) with the address
// 0.0.0.0:0, and onError gets one error. This precedes every other reason: it does not matter which command it is,
// whether the proxy offers it, and what the reserved byte is. The reply comes as soon as the first 4 bytes of the command
// are there, whether anything follows or not.
// Reason: RFC 1928 defines X'08' for exactly this. Nobody knows how long such an address is, so the proxy can neither
// wait for the rest nor repeat the address.
// Source: owner for the reply and its address, that it precedes the other reasons was chosen by the agents.
func TestRefusedCommand_unknownAddressType(t *testing.T) {
	t.Parallel()

	type args struct {
		command  commandType
		reserved byte
		noListen bool
	}
	type mockSet struct {
		operations *MockOperations
	}

	tests := map[string]struct {
		args args
	}{
		"CONNECT":                     {args{command: connect}},
		"BIND":                        {args{command: bind}},
		"BIND without Listen":         {args{command: bind, noListen: true}},
		"UDP ASSOCIATE":               {args{command: udpAssoc}},
		"unknown command":             {args{command: 9}},
		"reserved byte that is not 0": {args{command: connect, reserved: 1}},
	}
	setupMocks := func(t *testing.T) mockSet { return mockSet{uncalled(t)} }
	check := func(t *testing.T, got refusal) {
		require.Equal(t, []byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0}, got.reply)
		require.Len(t, got.errs, 1)
		require.ErrorIs(t, got.errs[0], errInvalidAddrType)
	}

	for name, tt := range tests {
		for _, addrType := range []byte{0, 2, 5, 255} { // the known ones are 1, 3 and 4
			for restName, rest := range map[string][]byte{"only 4 bytes": nil, "whole command": {192, 0, 2, 7, 0, 80}} {
				t.Run(fmt.Sprintf("%s, type %d, %s", name, addrType, restName), func(t *testing.T) {
					t.Parallel()
					command := append([]byte{5, byte(tt.args.command), tt.args.reserved, addrType}, rest...)
					afterEachLogin(t, command, func(t *testing.T) *SOCKS5 {
						ms := setupMocks(t)
						svc := &SOCKS5{connect: ms.operations.Connect, resolve: ms.operations.Resolve}
						if !tt.args.noListen {
							svc.listen = ms.operations.Listen
						}
						return svc
					}, check)
				})
			}
		}
	}
}

// A command whose reserved byte is not 0 gets the only reply X'01' (general failure), and onError gets one error. This
// precedes every other reason except for an unknown address type. The reserved byte of the reply itself is 0.
// Reason: RFC 1928 demands 0 and has no status of its own for this.
// Source: that there is a reply with a status follows, X'01' and the order were chosen by the agents.
func TestRefusedCommand_reservedByte(t *testing.T) {
	t.Parallel()

	type args struct {
		command     commandType
		noListen    bool
		destination []byte
	}
	type mockSet struct {
		operations *MockOperations
	}

	tests := map[string]struct {
		args args
	}{
		"CONNECT to IPv4":             {args{command: connect, destination: destination(address4, 80)}},
		"CONNECT to IPv6":             {args{command: connect, destination: destination(address6, 80)}},
		"CONNECT to a name":           {args{command: connect, destination: destination(addressName, 80)}},
		"CONNECT to an empty name":    {args{command: connect, destination: destination(emptyName, 80)}},
		"CONNECT to port 0":           {args{command: connect, destination: destination(address4, 0)}},
		"BIND":                        {args{command: bind, destination: destination(address4, 21)}},
		"BIND to port 0":              {args{command: bind, destination: destination(anyIPv4, 0)}},
		"BIND to an empty name":       {args{command: bind, destination: destination(emptyName, 21)}},
		"BIND without Listen":         {args{command: bind, noListen: true, destination: destination(address4, 21)}},
		"UDP ASSOCIATE":               {args{command: udpAssoc, destination: destination(anyIPv4, 0)}},
		"unknown command":             {args{command: 9, destination: destination(address4, 80)}},
		"unknown command, empty name": {args{command: 9, destination: destination(emptyName, 0)}},
	}
	setupMocks := func(t *testing.T) mockSet { return mockSet{uncalled(t)} }
	check := func(t *testing.T, args args, got refusal) {
		require.Equal(t, append([]byte{5, 1, 0}, args.destination...), got.reply)
		require.Len(t, got.errs, 1)
	}

	for name, tt := range tests {
		for _, reserved := range []byte{1, 255} {
			t.Run(fmt.Sprintf("%s, %d", name, reserved), func(t *testing.T) {
				t.Parallel()
				command := append([]byte{5, byte(tt.args.command), reserved}, tt.args.destination...)
				afterEachLogin(t, command, func(t *testing.T) *SOCKS5 {
					ms := setupMocks(t)
					svc := &SOCKS5{connect: ms.operations.Connect, resolve: ms.operations.Resolve}
					if !tt.args.noListen {
						svc.listen = ms.operations.Listen
					}
					return svc
				}, func(t *testing.T, got refusal) { check(t, tt.args, got) })
			})
		}
	}
}

// A command that the proxy does not offer gets the only reply
//   - X'07' (command not supported) if it is UDP ASSOCIATE or unknown,
//   - X'02' (not allowed) if it is BIND and Options.Listen is not set.
//
// It does not matter which address and port it names, also port 0 and an empty domain name. No name is resolved.
// Reason: where a command leads does not matter if it is not offered. RFC 1928 lets a client of UDP ASSOCIATE send zeros
// if it does not know its address yet.
// Source: X'07' follows, X'02' for every address was chosen by the agents.
//
// onError gets one error: for BIND one that matches ErrNotAllowed, for UDP ASSOCIATE the same as for an unknown command.
// Reason: a refusal that is hidden cannot be found in the log, and an unwanted line can be dropped. For the owner of
// the server BIND without Options.Listen is the same as ErrNotAllowed from Options.Listen.
// Source: owner, issue #43.
func TestRefusedCommand_notOffered(t *testing.T) {
	t.Parallel()

	type args struct {
		commands []commandType
	}
	type mockSet struct {
		operations *MockOperations
	}

	tests := map[string]struct {
		args   args
		status commandStatus
		want   error
	}{
		"UDP ASSOCIATE":       {args{[]commandType{udpAssoc}}, notSupported, errUnsupportedCommand},
		"BIND without Listen": {args{[]commandType{bind}}, notAllowed, ErrNotAllowed},
		"unknown command":     {args{unknownCommands}, notSupported, errUnsupportedCommand},
	}
	setupMocks := func(t *testing.T) mockSet { return mockSet{uncalled(t)} }

	for name, tt := range tests {
		for _, command := range tt.args.commands {
			for _, addr := range []address{address4, address6, addressName, emptyName, anyIPv4, anyIPv6} {
				for _, port := range []uint16{0, 80} {
					t.Run(fmt.Sprintf("%s %d, %s, port %d", name, command, addr.name, port), func(t *testing.T) {
						t.Parallel()
						to := destination(addr, port)
						afterEachLogin(t, append([]byte{5, byte(command), 0}, to...), func(t *testing.T) *SOCKS5 {
							ms := setupMocks(t)
							return &SOCKS5{connect: ms.operations.Connect, resolve: ms.operations.Resolve}
						}, func(t *testing.T, got refusal) {
							require.Equal(t, append([]byte{5, byte(tt.status), 0}, to...), got.reply)
							require.Len(t, got.errs, 1)
							require.ErrorIs(t, got.errs[0], tt.want)
						})
					})
				}
			}
		}
	}
}

// CONNECT and BIND to an empty domain name get the only reply X'04' (host unreachable), and onError gets one error that
// matches ErrHostUnreachable. The port does not matter, also port 0 in CONNECT. A name of one character is
// a possible one: CONNECT passes it to Options.Connect and BIND to the resolver.
// Reason: no host can have an empty name. The client gets the same reply as for a name that has no address.
// Source: follows from the replies to names without an address in BIND (issue #8) and in CONNECT (issue #19).
func TestRefusedCommand_emptyName(t *testing.T) {
	t.Parallel()

	type args struct {
		command commandType
		name    string
		port    uint16
	}
	type mockSet struct {
		operations *MockOperations
	}

	failure := errors.New("failed by the test")
	nothingCalled := func(t *testing.T, _ args) mockSet { return mockSet{uncalled(t)} }
	unreachable := func(t *testing.T, args args, got refusal) {
		to := destination(emptyName, args.port)
		require.Equal(t, append([]byte{5, 4, 0}, to...), got.reply)
		require.Len(t, got.errs, 1)
		require.ErrorIs(t, got.errs[0], ErrHostUnreachable)
	}
	// The command is carried out up to the failure of the mock.
	failed := func(t *testing.T, args args, got refusal) {
		to := destination(address{addrType: domainName, addr: []byte(args.name)}, args.port)
		require.Equal(t, append([]byte{5, 1, 0}, to...), got.reply)
		require.Len(t, got.errs, 1)
		require.ErrorIs(t, got.errs[0], failure)
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T, args args) mockSet
		check      func(t *testing.T, args args, got refusal)
	}{
		"CONNECT, empty":         {args{connect, "", 80}, nothingCalled, unreachable},
		"CONNECT, empty, port 0": {args{connect, "", 0}, nothingCalled, unreachable},
		"BIND, empty":            {args{bind, "", 21}, nothingCalled, unreachable},
		"BIND, empty, port 0":    {args{bind, "", 0}, nothingCalled, unreachable},
		"CONNECT, one character": {
			args: args{connect, "a", 80},
			setupMocks: func(t *testing.T, args args) mockSet {
				ms := mockSet{NewMockOperations(gomock.NewController(t))}
				ms.operations.EXPECT().Connect(gomock.Any(), int(domainName), []byte(args.name), int(args.port)).
					Return(nil, failure)
				return ms
			},
			check: failed,
		},
		"BIND, one character": {
			args: args{bind, "a", 21},
			setupMocks: func(t *testing.T, args args) mockSet {
				ms := mockSet{NewMockOperations(gomock.NewController(t))}
				ms.operations.EXPECT().Resolve(gomock.Any(), args.name).Return([]net.IP{address4.addr}, nil)
				ms.operations.EXPECT().Listen().Return(nil, failure)
				return ms
			},
			check: failed,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			to := destination(address{addrType: domainName, addr: []byte(tt.args.name)}, tt.args.port)
			afterEachLogin(t, append([]byte{5, byte(tt.args.command), 0}, to...), func(t *testing.T) *SOCKS5 {
				ms := tt.setupMocks(t, tt.args)
				return &SOCKS5{
					connect: ms.operations.Connect,
					listen:  ms.operations.Listen,
					resolve: ms.operations.Resolve,
				}
			}, func(t *testing.T, got refusal) { tt.check(t, tt.args, got) })
		})
	}
}

// CONNECT to port 0 gets the only reply X'01' (general failure), and onError gets one error. Every other port, from
// 1 to 65535, is passed to Options.Connect.
// Reason: nothing can listen on port 0, and RFC 1928 has no status for it.
// Source: that there is a reply with a status follows, X'01' was chosen by the agents.
func TestRefusedCommand_connectToPortZero(t *testing.T) {
	t.Parallel()

	type args struct {
		port uint16
	}
	type mockSet struct {
		operations *MockOperations
	}

	connected := func(t *testing.T, args args, to address) mockSet {
		ms := mockSet{NewMockOperations(gomock.NewController(t))}
		ms.operations.EXPECT().Connect(gomock.Any(), int(to.addrType), to.addr, int(args.port)).
			Return(nil, ErrConnectionRefused)
		return ms
	}
	refusedByServer := func(t *testing.T, args args, to address, got refusal) {
		require.Equal(t, append([]byte{5, 5, 0}, destination(to, args.port)...), got.reply)
		require.Len(t, got.errs, 1)
		require.ErrorIs(t, got.errs[0], ErrConnectionRefused)
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T, args args, to address) mockSet
		check      func(t *testing.T, args args, to address, got refusal)
	}{
		"port 0": {
			args:       args{port: 0},
			setupMocks: func(t *testing.T, _ args, _ address) mockSet { return mockSet{uncalled(t)} },
			check: func(t *testing.T, args args, to address, got refusal) {
				require.Equal(t, append([]byte{5, 1, 0}, destination(to, args.port)...), got.reply)
				require.Len(t, got.errs, 1)
			},
		},
		"port 1":     {args{port: 1}, connected, refusedByServer},
		"port 65535": {args{port: 65535}, connected, refusedByServer},
	}

	for name, tt := range tests {
		for _, to := range slices.Concat(allAddresses, []address{anyIPv4, anyIPv6}) {
			t.Run(name+", "+to.name, func(t *testing.T) {
				t.Parallel()
				command := append([]byte{5, byte(connect), 0}, destination(to, tt.args.port)...)
				afterEachLogin(t, command, func(t *testing.T) *SOCKS5 {
					ms := tt.setupMocks(t, tt.args, to)
					return &SOCKS5{
						connect: ms.operations.Connect,
						listen:  ms.operations.Listen,
						resolve: ms.operations.Resolve,
					}
				}, func(t *testing.T, got refusal) { tt.check(t, tt.args, to, got) })
			})
		}
	}
}

// A command whose version is not 5 gets no reply, whatever its other fields are, also if each of them alone would be
// a reason for one. onError gets one error.
// Reason: its sender does not speak SOCKS5 and would not understand the reply.
// Source: chosen by the agents.
func TestRefusedCommand_otherVersion(t *testing.T) {
	t.Parallel()

	type args struct {
		rest []byte // what follows the version
	}
	type mockSet struct {
		operations *MockOperations
	}

	tests := map[string]struct {
		args args
	}{
		"CONNECT":                     {args{append([]byte{1, 0}, destination(address4, 80)...)}},
		"BIND":                        {args{append([]byte{2, 0}, destination(address4, 21)...)}},
		"UDP ASSOCIATE":               {args{append([]byte{3, 0}, destination(anyIPv4, 0)...)}},
		"unknown command":             {args{append([]byte{9, 0}, destination(address4, 80)...)}},
		"reserved byte that is not 0": {args{append([]byte{1, 1}, destination(address4, 80)...)}},
		"unknown address type":        {args{[]byte{1, 0, 9, 192, 0, 2, 7, 0, 80}}},
		"empty domain name":           {args{append([]byte{1, 0}, destination(emptyName, 80)...)}},
		"CONNECT to port 0":           {args{append([]byte{1, 0}, destination(address4, 0)...)}},
	}
	setupMocks := func(t *testing.T) mockSet { return mockSet{uncalled(t)} }
	check := func(t *testing.T, got refusal) {
		require.Empty(t, got.reply)
		require.Len(t, got.errs, 1)
	}

	for name, tt := range tests {
		for _, version := range []byte{0, 4, 6} {
			t.Run(fmt.Sprintf("%s, version %d", name, version), func(t *testing.T) {
				t.Parallel()
				afterEachLogin(t, append([]byte{version}, tt.args.rest...), func(t *testing.T) *SOCKS5 {
					ms := setupMocks(t)
					return &SOCKS5{
						connect: ms.operations.Connect,
						listen:  ms.operations.Listen,
						resolve: ms.operations.Resolve,
					}
				}, check)
			})
		}
	}
}
