package proxyme

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Requirements for what the agreed protection level of GSSAPI means for the rest of the session. The offered level is what
// the client has asked for, the agreed one is what AcceptProtectionLevel has returned without an error. Only the agreed
// one decides:
//   - 0 means no protection. Once the client has got the level, the session goes on in plain text, exactly as after
//     a login by password, and Encode and Decode are not called any more.
//   - After any other value everything is encapsulated: it goes through Encode and Decode in messages X'01' X'03'.
//
// Reason: 0 is the consent of the owner of the server to a session without protection, and a client that gets it
// does not encapsulate either. RFC 1961 does not know this level, but curl works only with it, whatever it has offered.
//
// Source of all of them: the owner, issue #42.
//
// The sessions in memory run in a bubble of testing/synctest. All tests are meant to be run with -race. The promises that
// hold after every login also run with plainGSSLogin, see allLogins.

// agreeingToPlain returns an implementation that accepts the client and agrees to level 0. After Encode of this level
// every further call of any method fails the test.
func agreeingToPlain(t *testing.T, offered byte) *MockGSSAPI {
	t.Helper()
	gssapi := NewMockGSSAPI(gomock.NewController(t))
	gomock.InOrder(
		gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptContext),
		gssapi.EXPECT().Decode(gomock.Any()).DoAndReturn(maskGSSAPI{}.Decode),
		gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(func(level byte) (byte, error) {
			assert.Equal(t, offered, level, "the offered level")
			return 0, nil
		}),
		gssapi.EXPECT().Encode(gomock.Any()).DoAndReturn(func(data []byte) ([]byte, error) {
			assert.Equal(t, []byte{0}, data, "what Encode gets for the level")
			return mask(data), nil
		}),
	)
	expectNoFurtherCall(t, gssapi)
	return gssapi
}

// offeredLevels are the levels that a client may offer: none and those of RFC 1961.
var offeredLevels = []byte{0, 1, 2, 3}

// If 0 is agreed, whatever level is offered, the client gets one message X'01' X'02' whose token is what Encode has made of
// the single byte 0. Then it sends its command in plain text. The command is carried out or refused as after any other
// login, and the client gets the reply in plain text. After Encode of the level no method is called.
// Example: the client offers 2 and gets Encode of 0. It sends X'05' X'01' X'00' and the address, Options.Connect returns
// ErrHostUnreachable, and the client gets X'05' X'04' X'00' and the address.
// Reason: the client has to get the level in the form of RFC 1961 in any case, and then 0 means no protection.
func TestGSSPlaintext_commandAndReply(t *testing.T) {
	t.Parallel()

	type args struct {
		command commandType
		status  commandStatus
	}
	type mockSet struct {
		operations *MockOperations
	}
	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T) mockSet
	}{
		"CONNECT fails": {args{connect, hostUnreachable}, func(t *testing.T) mockSet {
			ms := mockSet{NewMockOperations(gomock.NewController(t))}
			ms.operations.EXPECT().Connect(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
				DoAndReturn(func(_ context.Context, addrType int, addr []byte, port int) (net.Conn, error) {
					assert.Equal(t, int(ipv4), addrType)
					assert.Equal(t, []byte(localPeer.IP.To4()), addr)
					assert.Equal(t, localPeer.Port, port)
					return nil, ErrHostUnreachable
				})
			return ms
		}},
		"BIND fails": {args{bind, sockFailure}, func(t *testing.T) mockSet {
			ms := mockSet{NewMockOperations(gomock.NewController(t))}
			ms.operations.EXPECT().Listen().Return(nil, errors.New("refused by the test"))
			return ms
		}},
		"UDP ASSOCIATE is refused": {args{udpAssoc, notSupported}, func(t *testing.T) mockSet {
			return mockSet{uncalled(t)}
		}},
	}

	for name, tt := range tests {
		for _, offered := range offeredLevels {
			t.Run(fmt.Sprintf("%s, %d offered", name, offered), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					ms := tt.setupMocks(t)
					svc := &SOCKS5{
						auth:    byGSSAPI(agreeingToPlain(t, offered)),
						connect: ms.operations.Connect,
						listen:  ms.operations.Listen,
					}
					command := commandTo(tt.args.command, localPeer)

					s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
					s.run(plainGSSLogin(offered).with(command, failed(command, tt.args.status)))
					s.expectClosed()
					s.expectReturn()
				})
			})
		}
	}
}

// If 0 is agreed, whatever level is offered, and CONNECT or BIND succeeds, every reply and the data of both directions are
// in plain text. The data arrives unchanged, and the end of each direction is passed on, while the other one goes on.
// Encode and Decode are not called. This holds with and without IdleTimeout, and also over real TCP connections, which
// the library may relay in another way.
// Reason: see above, and a level without protection must not take anything else away from the session.
func TestGSSPlaintext_relaysBothDirections(t *testing.T) {
	t.Parallel()

	for transport, overTCP := range map[string]bool{"in memory": false, "real TCP": true} {
		for name, o := range tunnels(overTCP) {
			for _, offered := range offeredLevels {
				for orderName, clientFirst := range map[string]bool{"client ends first": true, "server ends first": false} {
					o.run(t, fmt.Sprintf("%s, %s, %d offered, %s", transport, name, offered, orderName),
						func(t *testing.T, o tunnel) {
							newSide, start := newRemoteSide, startMemorySession
							if o.overTCP {
								newSide, start = newTCPRemoteSide, startSession
							}
							remote := newSide(t, o.command)
							svc := &SOCKS5{
								auth:        byGSSAPI(agreeingToPlain(t, offered)),
								connect:     remote.operations.Connect,
								listen:      remote.operations.Listen,
								idleTimeout: cmp.Or(o.idleTimeout, DefaultIdleTimeout),
							}

							s := start(t, svc.Handle, clientKinds[0].wrap)
							s.run(plainGSSLogin(offered).exchanges)
							var first, second endingConn = remote.relay(s), s.client.(endingConn)
							if clientFirst {
								first, second = second, first
							}
							passOn(t, first, second, pattern(200_000))
							passOn(t, second, first, pattern(100_000))
							require.Empty(t, s.expectReturn(), "onError was called")
						})
				}
			}
		}
	}
}

// If 0 is agreed, BIND also passes on in plain text what the client sends together with its command and while BIND still
// waits for the peer. The peer gets it complete and in order, followed by what the client sends later.
// Reason: see above. The proxy reads from the client during the wait, which is another way for the data.
func TestGSSPlaintext_dataDuringWaitOfBind(t *testing.T) {
	t.Parallel()

	for _, offered := range offeredLevels {
		t.Run(fmt.Sprintf("%d offered", offered), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				operations, listener := listening(t)
				svc := &SOCKS5{
					auth:    byGSSAPI(agreeingToPlain(t, offered)),
					connect: operations.Connect,
					listen:  operations.Listen,
				}
				early := pattern(5000)

				s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
				s.run(plainGSSLogin(offered).exchanges)
				_ = s.client.SetWriteDeadline(time.Time{})
				sent := make(chan error, 2)
				send := func(data []byte) {
					_, err := s.client.Write(data)
					sent <- err
				}
				go send(append(commandTo(bind, namedPeer), early[:10]...))
				s.expectReply(succeeded)
				require.NoError(t, <-sent, "send with the command")
				go send(early[10:])
				time.Sleep(time.Minute)
				peer := listener.dial(t, namedPeer)
				s.expectReply(succeeded)
				expectSame(t, receive(t, peer, len(early)), early)
				require.NoError(t, <-sent, "send during the wait")

				expectRelayed(t, s.client, peer)
				expectRelayed(t, peer, s.client)
			})
		})
	}
}

// If the client offers 0 and another level is agreed, the command, the replies and the data of both directions are
// encapsulated, after CONNECT and BIND. This holds for every agreed value other than 0, also for those that RFC 1961 does
// not know.
// Example: the client offers 0 and AcceptProtectionLevel(0) returns 1. The client gets Encode of 1, and its command is
// taken from a message X'01' X'03' by Decode.
// Reason: the agreed level decides, not the offered one. An implementation that demands protection must get it.
func TestGSSProtection_offeredZeroDoesNotTurnItOff(t *testing.T) {
	t.Parallel()

	type mockSet struct {
		gssapi *MockGSSAPI
	}
	setupMocks := func(t *testing.T, agreed byte) mockSet {
		ms := mockSet{NewMockGSSAPI(gomock.NewController(t))}
		ms.gssapi.EXPECT().AcceptContext(gomock.Any()).DoAndReturn(maskGSSAPI{}.AcceptContext)
		ms.gssapi.EXPECT().AcceptProtectionLevel(gomock.Any()).DoAndReturn(func(level byte) (byte, error) {
			assert.Equal(t, byte(0), level, "the offered level")
			return agreed, nil
		})
		ms.gssapi.EXPECT().Decode(gomock.Any()).MinTimes(1).DoAndReturn(maskGSSAPI{}.Decode)
		ms.gssapi.EXPECT().Encode(gomock.Any()).MinTimes(1).DoAndReturn(maskGSSAPI{}.Encode)
		return ms
	}

	for _, agreed := range []byte{1, 2, 3, 4, 255} {
		for relayName, relay := range relayCases {
			t.Run(fmt.Sprintf("%d agreed, %s", agreed, relayName), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					ms := setupMocks(t, agreed)
					operations, remote := reaching(t, relay.command, nil)
					svc := &SOCKS5{
						auth:        byGSSAPI(ms.gssapi),
						connect:     operations.Connect,
						listen:      operations.Listen,
						idleTimeout: relay.idleTimeout,
					}

					s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
					s.run(gssLogin.exchanges[:2])
					s.run([]exchange{{
						gssMessage(gssProtection, mask([]byte{0})), gssMessage(gssProtection, mask([]byte{agreed})),
					}})
					raw := s.client.(*memoryConn)
					client := &gssClient{Conn: raw} // takes nothing but encapsulated messages
					s.client = client
					s.reach(relay.command)
					passOn(t, client, remote, pattern(100_000))
					passOn(t, remote, client, pattern(200_000))
					require.Empty(t, s.expectBothClosed(raw, remote), "onError was called")
				})
			})
		}
	}
}

// If 0 is agreed and the client goes on with encapsulated messages all the same, it gets no reply, there is no access, no
// method of the implementation is called, and onError gets one error. The bytes are read as a command in plain text, and
// its version would be 1:
//   - If they are enough for a command, or the 4th one is no address type, the session ends at once, because the version
//     is not 5. Example: X'01' X'03' X'00' X'0A' and the 10 bytes of an encapsulated command.
//   - If they look like the beginning of a longer command, the proxy waits for the rest until HandshakeTimeout.
//     Example: X'01' X'03' X'00' X'03' X'50' X'54' X'55' looks like a domain name of 80 bytes.
//
// Reason: the two sides do not understand each other, and nothing may be guessed here.
func TestGSSPlaintext_encapsulatedCommandIsNotCarriedOut(t *testing.T) {
	t.Parallel()

	type args struct {
		sent []byte
	}
	command := commandTo(connect, localPeer)
	tests := map[string]struct {
		args  args
		after time.Duration
		want  error
	}{
		"CONNECT in one message": {args{gssLogin.pack(command)}, 0, errInvalidCommandVersion},
		"BIND in one message":    {args{gssLogin.pack(commandTo(bind, localPeer))}, 0, errInvalidCommandVersion},
		"only the head of a message with 10 bytes": {
			args{[]byte{1, 3, 0, 10}}, 0, errInvalidCommandVersion},
		"a message for each byte, enough for IPv4": {
			args{gssLogin.pack(split(command, 1)...)}, 0, errInvalidCommandVersion},
		"looks like a domain name of 80 bytes": {
			args{[]byte{1, 3, 0, 3, 0x50, 0x54, 0x55}}, DefaultHandshakeTimeout, os.ErrDeadlineExceeded},
		"looks like an IPv4 address": {
			args{gssLogin.pack(command[:1])}, DefaultHandshakeTimeout, os.ErrDeadlineExceeded},
		"looks like an IPv6 address": {
			args{gssLogin.pack(command[:4])}, DefaultHandshakeTimeout, os.ErrDeadlineExceeded},
	}

	for name, tt := range tests {
		for _, offered := range offeredLevels {
			t.Run(fmt.Sprintf("%s, %d offered", name, offered), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					operations := uncalled(t)
					svc := &SOCKS5{
						auth:             byGSSAPI(agreeingToPlain(t, offered)),
						connect:          operations.Connect,
						listen:           operations.Listen,
						resolve:          operations.Resolve,
						handshakeTimeout: DefaultHandshakeTimeout,
					}

					s := startMemorySession(t, svc.Handle, clientKinds[0].wrap)
					s.run(plainGSSLogin(offered).exchanges)
					// The client reads all the time and keeps its own end open.
					_ = s.client.SetDeadline(time.Time{})
					rest := make(chan []byte, 1)
					go func() {
						got, _ := io.ReadAll(s.client)
						rest <- got
					}()
					go func() { _, _ = io.Copy(s.client, bytes.NewReader(tt.args.sent)) }()

					expectAfter(t, tt.after, func() { s.expectOneError(tt.want) })
					require.Empty(t, <-rest, "the client got a reply")
				})
			})
		}
	}
}
