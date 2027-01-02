package proxyme

import (
	"fmt"
	"io"
)

// as defined http://www.ietf.org/rfc/rfc1928.txt
// as defined http://www.ietf.org/rfc/rfc1929.txt

// loginAccepted is the status that lets the client in by username and password
const loginAccepted uint8 = 0

// refused ends the message X'01' X'FF', which refuses a client in both subnegotiations: it is a status in RFC 1929 and
// stands in place of the message type in RFC 1961.
const refused uint8 = 0xff

type authHandler interface {
	// auth method according to rfc 1928
	method() authMethod
	// auth conducts auth on the connection and returns the one on which the session goes on: conn itself, or
	// an encapsulated one if the method protects what follows
	auth(conn io.ReadWriteCloser) (io.ReadWriteCloser, error)
}

type noAuth struct{}

func (a noAuth) method() authMethod {
	return typeNoAuth
}

func (a noAuth) auth(conn io.ReadWriteCloser) (io.ReadWriteCloser, error) {
	// no auth just returns conn itself
	return conn, nil
}

type usernameAuth struct {
	authenticator func(user, pass []byte) error
}

func (a usernameAuth) method() authMethod {
	return typeLogin
}

func (a usernameAuth) auth(conn io.ReadWriteCloser) (io.ReadWriteCloser, error) {
	var req loginRequest
	if _, err := req.ReadFrom(conn); err != nil {
		return conn, fmt.Errorf("sock read: %w", err)
	}

	if err := req.validate(); err != nil {
		if req.version != subnVersion {
			return conn, err // the sender does not speak this protocol and would not understand a reply
		}
		return conn, refuse(conn, err)
	}

	if err := a.authenticator(req.username, req.password); err != nil {
		return conn, refuse(conn, err)
	}

	if _, err := writeMessage(conn, []byte{subnVersion, loginAccepted}); err != nil {
		return conn, fmt.Errorf("sock write: %w", err)
	}

	return conn, nil
}

// refuse tells the client that its authentication is refused and returns the reason, which ends the session. The reason
// is what the owner of the server needs, so a failure to tell the client does not replace it.
func refuse(conn io.Writer, reason error) error {
	_, _ = writeMessage(conn, []byte{subnVersion, refused})

	return reason
}

const (
	gssMaxTokenSize = 1<<16 - 1

	// gssapi message types
	gssAuthentication uint8 = 1
	gssProtection     uint8 = 2
	gssEncapsulation  uint8 = 3

	// gssNoProtection is the protection level without encapsulation. RFC 1961 does not know it, but curl needs it.
	gssNoProtection byte = 0
)

type gssapiAuth struct {
	gssapi func() (GSSAPI, error)
}

func (a gssapiAuth) method() authMethod {
	return typeGSSAPI
}

// auth authenticates the client and agrees with it on the protection level, which selects the connection for the rest
// of the session: conn itself or an encapsulated one.
func (a gssapiAuth) auth(conn io.ReadWriteCloser) (io.ReadWriteCloser, error) {
	gssapi, err := a.gssapi()
	if err != nil {
		return conn, refuse(conn, err)
	}

	// authenticate stage: one round for each token of the client until the context is complete.
	// The limit for the whole handshake also ends rounds that never complete.
	for complete := false; !complete; {
		err := gssRound(conn, gssAuthentication, func(token []byte) (output []byte, err error) {
			// The output may be empty. It is only what the client gets and says nothing about the state of
			// the context: an unfinished one may have no output, too.
			if complete, output, err = gssapi.AcceptContext(token); err != nil {
				return nil, fmt.Errorf("accept client context: %w", err)
			}
			return output, nil
		})
		if err != nil {
			return conn, err
		}
	}

	// agreement message protection stage
	var level byte
	err = gssRound(conn, gssProtection, func(token []byte) (output []byte, err error) {
		level, output, err = agreeProtection(gssapi, token)
		return output, err
	})
	if err != nil {
		return conn, err
	}

	if level == gssNoProtection {
		return conn, nil
	}

	return &gssConn{
		raw:    conn,
		gssapi: gssapi,
		turn:   make(chan struct{}, 1),
	}, nil
}

// gssRound receives one message of the negotiation and sends the token that answer returns for it. If the client cannot
// get such an answer, whatever the reason is, it is refused. Only a failure of the connection leaves it
// without a message: there is nobody to refuse then.
func gssRound(conn io.ReadWriter, messageType uint8, answer func(token []byte) ([]byte, error)) error {
	var request gssapiMessage
	if _, err := request.ReadFrom(conn); err != nil {
		return fmt.Errorf("sock read: %w", err)
	}

	reply, err := gssReply(request, messageType, answer)
	if err != nil {
		return refuse(conn, err)
	}

	if _, err := writeMessage(conn, reply); err != nil {
		return fmt.Errorf("sock write: %w", err)
	}

	return nil
}

// gssReply returns the encoded reply to a request that has to be of the given type.
func gssReply(request gssapiMessage, messageType uint8, answer func(token []byte) ([]byte, error)) ([]byte, error) {
	if err := request.validate(messageType); err != nil {
		return nil, err
	}

	token, err := answer(request.token)
	if err != nil {
		return nil, err
	}

	reply := gssapiMessage{version: subnVersion, messageType: messageType, token: token}

	return reply.encode()
}

// agreeProtection returns the agreed protection level and the answer that tells it to the client. The token holds
// the level that the client offers.
func agreeProtection(gssapi GSSAPI, token []byte) (level byte, output []byte, err error) {
	data, err := gssapi.Decode(token)
	if err != nil {
		return 0, nil, err
	}

	if len(data) != 1 {
		return 0, nil, fmt.Errorf("%w: %d bytes", errInvalidProtectionLevel, len(data))
	}

	// takes the security context protection level which the server agrees to
	level, err = gssapi.AcceptProtectionLevel(data[0])
	if err != nil {
		return 0, nil, err
	}

	output, err = gssapi.Encode([]byte{level})

	return level, output, err
}
