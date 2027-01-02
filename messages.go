package proxyme

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// Reasons to refuse a message.
var (
	errInvalidAuthVersion = errors.New("invalid authenticate.version")
	errEmptyMethods       = errors.New("empty authenticate.methods")

	errInvalidCommandVersion = errors.New("invalid command.version")
	errInvalidAddrType       = errors.New("invalid address type")
	errInvalidRsv            = errors.New("invalid command.rsv")
	errInvalidAddr           = errors.New("invalid address")
	errEmptyName             = fmt.Errorf("%w: empty domain name", ErrHostUnreachable)
	errInvalidPort           = errors.New("invalid port")

	errInvalidSubnVersion = errors.New("invalid subnegotion version")
	errEmptyUsername      = errors.New("empty username")
	errEmptyPassword      = errors.New("empty password")
	errInvalidTokenSize   = errors.New("invalid token size")
	errInvalidMessageType = errors.New("invalid gssapi subnegation message type")

	errInvalidProtectionLevel = errors.New("gssapi protection level is not one byte")
)

// A message is one thing for the connection: it is written by one call of Write or not at all, and read in a few
// parts that never reach beyond its end.

// writeMessage writes a whole message at once.
func writeMessage(w io.Writer, message []byte) (int64, error) {
	n, err := w.Write(message)
	return int64(n), err
}

// messageReader reads one message part by part. A part must not be longer than what the message is known to have
// still: what comes after the message belongs to somebody else, or the client sends it only after the answer.
type messageReader struct {
	src io.Reader
	n   int64 // how much of the message has been read
}

// next returns the next size bytes of the message. The end of src is an ordinary one, io.EOF, only before
// the first byte of the message, later it is io.ErrUnexpectedEOF.
func (m *messageReader) next(size int) ([]byte, error) {
	part := make([]byte, size)
	n, err := io.ReadFull(m.src, part)
	m.n += int64(n)

	if err == io.EOF && m.n > 0 {
		err = io.ErrUnexpectedEOF
	}
	return part, err
}

type authRequest struct {
	version uint8
	methods []authMethod
}

func (a *authRequest) ReadFrom(r io.Reader) (int64, error) {
	message := messageReader{src: r}

	head, err := message.next(2)
	if err != nil {
		return message.n, err
	}
	a.version = head[0]

	methods, err := message.next(int(head[1]))
	if err != nil {
		return message.n, err
	}
	a.methods = make([]authMethod, len(methods))
	for i, method := range methods {
		a.methods[i] = authMethod(method)
	}

	return message.n, nil
}

func (a *authRequest) validate() error {
	if a.version != protoVersion {
		return fmt.Errorf("%w: %d", errInvalidAuthVersion, a.version)
	}

	if len(a.methods) == 0 {
		return errEmptyMethods
	}

	return nil
}

type authReply struct {
	method authMethod
}

func (a authReply) WriteTo(w io.Writer) (int64, error) {
	return writeMessage(w, []byte{protoVersion, byte(a.method)})
}

type commandRequest struct {
	version     uint8 // MUST BE 5
	commandType commandType
	rsv         uint8 // MUST BE 0
	addressType addressType
	addr        []byte
	port        uint16
}

func (c *commandRequest) ReadFrom(r io.Reader) (int64, error) {
	message := messageReader{src: r}

	head, err := message.next(4)
	if err != nil {
		return message.n, err
	}
	c.version = head[0]
	c.commandType = commandType(head[1])
	c.rsv = head[2]
	c.addressType = addressType(head[3])

	var size int
	switch c.addressType {
	case ipv4:
		size = net.IPv4len
	case ipv6:
		size = net.IPv6len
	case domainName:
		length, err := message.next(1)
		if err != nil {
			return message.n, err
		}
		size = int(length[0])
	default:
		// nobody knows how long the rest is
		return message.n, errInvalidAddrType
	}

	rest, err := message.next(size + 2)
	if err != nil {
		return message.n, err
	}
	c.addr = rest[:size]
	c.port = binary.BigEndian.Uint16(rest[size:])

	return message.n, nil
}

// validate returns the first reason why the command cannot be carried out, as far as the command itself shows it.
func (c *commandRequest) validate() error {
	if c.version != protoVersion {
		return fmt.Errorf("%w: %d", errInvalidCommandVersion, c.version)
	}

	if !c.addressType.known() {
		return fmt.Errorf("%w: %d", errInvalidAddrType, c.addressType)
	}

	if c.rsv != 0 {
		return fmt.Errorf("%w: %d", errInvalidRsv, c.rsv)
	}

	if (c.addressType == ipv4 && len(c.addr) != net.IPv4len) ||
		(c.addressType == ipv6 && len(c.addr) != net.IPv6len) {
		return fmt.Errorf("%w: %d %q", errInvalidAddr, c.addressType, string(c.addr))
	}

	// Only CONNECT goes to the destination. BIND judges the address when it looks for its peer and does not need
	// the port, and the other commands are not offered, whatever their destination is.
	if c.commandType == connect {
		if len(c.addr) == 0 {
			return errEmptyName
		}
		if c.port == 0 {
			return fmt.Errorf("%w: %d", errInvalidPort, c.port)
		}
	}

	return nil
}

type commandReply struct {
	rep         commandStatus
	rsv         uint8 // MUST BE 0
	addressType addressType
	addr        []byte
	port        uint16
}

func (r commandReply) WriteTo(w io.Writer) (int64, error) {
	if len(r.addr) > maxDomainSize {
		return 0, errInvalidAddr
	}

	message := []byte{protoVersion, byte(r.rep), r.rsv, byte(r.addressType)}

	switch r.addressType {
	case ipv4:
		if len(r.addr) != net.IPv4len {
			return 0, errInvalidAddrType
		}
	case ipv6:
		if len(r.addr) != net.IPv6len {
			return 0, errInvalidAddrType
		}
	case domainName:
		message = append(message, uint8(len(r.addr))) //nolint:gosec // longer names are refused above
	default:
		return 0, errInvalidAddrType
	}

	message = append(message, r.addr...)
	message = binary.BigEndian.AppendUint16(message, r.port)

	return writeMessage(w, message)
}

// loginRequest clients request username/passwd authenticate scenario
type loginRequest struct {
	version  uint8 // MUST BE 1
	username []byte
	password []byte
}

func (r *loginRequest) ReadFrom(reader io.Reader) (int64, error) {
	message := messageReader{src: reader}

	head, err := message.next(2)
	if err != nil {
		return message.n, err
	}
	r.version = head[0]

	// the username and the length of the password
	size := int(head[1])
	part, err := message.next(size + 1)
	if err != nil {
		return message.n, err
	}
	r.username = part[:size]

	r.password, err = message.next(int(part[size]))

	return message.n, err
}

func (r *loginRequest) validate() error {
	if r.version != subnVersion {
		return fmt.Errorf("%w: %d", errInvalidSubnVersion, r.version)
	}

	if len(r.username) == 0 {
		return errEmptyUsername
	}

	if len(r.password) == 0 {
		return errEmptyPassword
	}

	return nil
}

// loginReply servers respond on request username/password authentication
type loginReply struct {
	status loginStatus
}

func (l loginReply) WriteTo(w io.Writer) (int64, error) {
	return writeMessage(w, []byte{subnVersion, byte(l.status)})
}

const (
	maxTokenSize  = 1<<16 - 1
	maxDomainSize = 1<<8 - 1

	gssHeadSize = 4 // version, type and length of the token
)

// gssapiMessage server/client message
type gssapiMessage struct {
	version     uint8 // MUST BE 1
	messageType uint8
	token       []byte
}

// encode returns the message as it is sent.
func (m *gssapiMessage) encode() ([]byte, error) {
	if len(m.token) > gssMaxTokenSize {
		return nil, errInvalidTokenSize
	}

	message := make([]byte, 0, gssHeadSize+len(m.token))
	message = append(message, subnVersion, m.messageType)
	message = binary.BigEndian.AppendUint16(message, uint16(len(m.token))) //nolint:gosec // longer ones are refused above
	message = append(message, m.token...)

	return message, nil
}

func (m *gssapiMessage) WriteTo(w io.Writer) (int64, error) {
	message, err := m.encode()
	if err != nil {
		return 0, err
	}

	return writeMessage(w, message)
}

func (m *gssapiMessage) ReadFrom(reader io.Reader) (int64, error) {
	message := messageReader{src: reader}

	head, err := message.next(gssHeadSize)
	if err != nil {
		return message.n, err
	}
	m.version = head[0]
	m.messageType = head[1]

	m.token, err = message.next(int(binary.BigEndian.Uint16(head[2:])))

	return message.n, err
}

func (m *gssapiMessage) validate(messageType uint8) error {
	if m.version != subnVersion {
		return fmt.Errorf("%w: %d", errInvalidSubnVersion, m.version)
	}

	if len(m.token) > gssMaxTokenSize {
		return fmt.Errorf("too big token size: %d", len(m.token))
	}

	if m.messageType != messageType {
		return fmt.Errorf("%w: %d", errInvalidMessageType, m.messageType)
	}

	return nil
}
