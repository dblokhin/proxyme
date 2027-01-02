package proxyme

import (
	"fmt"
	"io"
)

// as defined http://www.ietf.org/rfc/rfc1928.txt
// as defined http://www.ietf.org/rfc/rfc1929.txt

type loginStatus uint8

const (
	success loginStatus = 0
	denied  loginStatus = 0xff
)

type authHandler interface {
	// auth method according to rfc 1928
	method() authMethod
	// auth conducts auth on the connection (and returns upgraded conn if needed)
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
		return conn, err
	}

	resp := loginReply{success}
	err := a.authenticator(req.username, req.password)
	if err != nil {
		resp.status = denied
	}

	// server response
	if _, err := resp.WriteTo(conn); err != nil {
		return conn, fmt.Errorf("sock write: %w", err)
	}

	// If the server returns a `failure' (STATUS value other than X'00') status,
	// it MUST close the  connection.
	// It will close if err != nil
	return conn, err
}

const (
	gssMaxTokenSize = 1<<16 - 1

	// gssapi message types
	gssAuthentication uint8 = 1
	gssProtection     uint8 = 2
	gssEncapsulation  uint8 = 3
)

type gssapiAuth struct {
	gssapi func() (GSSAPI, error)
}

func (a gssapiAuth) method() authMethod {
	return typeGSSAPI
}

// auth authenticates and returns encapsulated conn.
// encapsulated conn MUST be non nil.
func (a gssapiAuth) auth(conn io.ReadWriteCloser) (io.ReadWriteCloser, error) {
	gssapi, err := a.gssapi()
	if err != nil {
		return conn, err
	}

	// authenticate state
	if err := a.authenticate(gssapi, conn); err != nil {
		return conn, err
	}

	// agreement message protection stage
	if err := a.applyProtection(gssapi, conn); err != nil {
		return conn, err
	}

	// make encapsulated conn
	return &gssConn{
		raw:    conn,
		gssapi: gssapi,
	}, nil
}

func (a gssapiAuth) authenticate(gssapi GSSAPI, conn io.ReadWriteCloser) error {
	var msg gssapiMessage

	// authenticate stage: one round for each token of the client until the context is complete.
	// The limit for the whole handshake also ends rounds that never complete.
	for complete := false; !complete; {
		// 1. receive client token
		if _, err := msg.ReadFrom(conn); err != nil {
			return fmt.Errorf("sock read: %w", err)
		}

		if err := msg.validate(gssAuthentication); err != nil {
			return err
		}

		// 2. gss accept context
		var err error
		if complete, msg.token, err = gssapi.AcceptContext(msg.token); err != nil {
			// refuse the client's connection for any reason (GSS-API
			// authentication failure or otherwise)
			refuseMsg := []uint8{1, 0xff}
			_, _ = conn.Write(refuseMsg) // nolint

			return fmt.Errorf("accept client context: %w", err)
		}

		// 3. reply, with a token of zero length if there is none. It is only what the client gets
		// and says nothing about the state of the context: an unfinished one may have no token, too.
		if _, err := msg.WriteTo(conn); err != nil {
			return fmt.Errorf("sock write: %w", err)
		}
	}

	return nil
}

func (a gssapiAuth) applyProtection(gssapi GSSAPI, conn io.ReadWriteCloser) error {
	var msg gssapiMessage

	// 1. receive client request
	if _, err := msg.ReadFrom(conn); err != nil {
		return fmt.Errorf("sock read: %w", err)
	}

	if err := msg.validate(gssProtection); err != nil {
		return err
	}

	// 2. get payload
	data, err := gssapi.Decode(msg.token)
	if err != nil {
		return err
	}

	if len(data) != 1 {
		return fmt.Errorf("client send invalid protection level")
	}

	// 3. adjust protection lvl and takes security
	// context protection level which it agrees to
	lvl, err := gssapi.AcceptProtectionLevel(data[0])
	if err != nil {
		return err
	}

	// 4. encode result
	token, err := gssapi.Encode([]byte{lvl})
	if err != nil {
		return err
	}

	// 5. reply
	msg.token = token
	if _, err := msg.WriteTo(conn); err != nil {
		return fmt.Errorf("sock write: %w", err)
	}

	return nil
}
