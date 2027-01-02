package proxyme

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
)

var (
	ErrHostUnreachable    = errors.New("host unreachable")
	ErrNetworkUnreachable = errors.New("network unreachable")
	ErrNotAllowed         = errors.New("not allowed by ruleset")
	ErrConnectionRefused  = errors.New("connection refused")
	ErrTTLExpired         = errors.New("ttl expired")

	errRejectedMethods    = errors.New("rejected authenticate methods")
	errUnsupportedCommand = errors.New("unsupported command")
	errUnknownAddr        = errors.New("no tcp address with a valid ip")
	errAccept             = errors.New("listen accept")
	errEndNotPassed       = errors.New("end of the stream cannot be passed on")
)

// as defined http://www.ietf.org/rfc/rfc1928.txt

const (
	protoVersion uint8 = 5
	subnVersion  uint8 = 1
)

// authentication methods
type authMethod uint8

const (
	typeNoAuth authMethod = 0
	typeGSSAPI authMethod = 1
	typeLogin  authMethod = 2
	typeError  authMethod = 0xff
)

// authPriority holds all methods that the server knows, the preferred one first.
var authPriority = [...]authMethod{typeGSSAPI, typeLogin, typeNoAuth}

// address types based on RFC (atyp)
type addressType uint8

const (
	ipv4       addressType = 1
	domainName addressType = 3
	ipv6       addressType = 4
)

// known tells whether the form of an address of this type is known.
func (a addressType) known() bool {
	return a == ipv4 || a == domainName || a == ipv6
}

// protocol commands
type commandType uint8

const (
	connect  commandType = 1
	bind     commandType = 2
	udpAssoc commandType = 3
)

type commandStatus uint8

const (
	succeeded           commandStatus = 0
	sockFailure         commandStatus = 1 // general SOCKS server failure
	notAllowed          commandStatus = 2 // connection not allowed by ruleset
	networkUnreachable  commandStatus = 3 // network unreachable
	hostUnreachable     commandStatus = 4 // host unreachable
	connectionRefused   commandStatus = 5 // connection refused
	ttlExpired          commandStatus = 6 // ttl expired
	notSupported        commandStatus = 7 // command not supported
	addressNotSupported commandStatus = 8 // address type not supported
)

// SOCKS5 implements SOCKS5 protocol.
type SOCKS5 struct {
	auth   map[authMethod]authHandler
	listen func() (net.Listener, error) // listen for BIND command

	// connect establishes the connection for CONNECT command. The end of ctx interrupts the default one, and
	// the deadline of ctx tells it how to divide the time between the addresses of a name.
	// A custom one (Options.Connect) knows nothing about ctx.
	connect func(ctx context.Context, addressType int, addr []byte, port int) (net.Conn, error)

	// resolve returns the addresses of a domain name for BIND command. Any error of it means that the name
	// has no address. It is not called for a name that is an address in text form. The end of ctx interrupts it.
	resolve func(ctx context.Context, name string) ([]net.IP, error)

	// Time limits. New applies the defaults, so here zero and negative values mean no limit.
	handshakeTimeout time.Duration
	connectTimeout   time.Duration // limits connect; no limit if Options.Connect is specified
	bindTimeout      time.Duration // limits resolve, then anew the wait for the peer
	idleTimeout      time.Duration
}

// state is state through the SOCKS5 protocol negotiations.
type state struct {
	opts SOCKS5          // protocol options
	ctx  context.Context // stops the session when it ends, nil never ends

	conn    io.ReadWriteCloser // client connection
	methods []authMethod       // proposed authenticate methods by client
	method  authHandler        // chosen authenticate method (handler)
	command commandRequest     // command of the client to SOCKS5 server
	status  commandStatus      // what the reply that refuses the command tells the client

	// stream is what the client sends after its command, nil until the session starts to read it.
	stream io.Reader
}

// deadline returns when the context of the session ends at the latest, ok is false if this is unknown.
func (s *state) deadline() (end time.Time, ok bool) {
	if s.ctx == nil {
		return time.Time{}, false
	}
	return s.ctx.Deadline()
}

// stopped returns the error that reports the end of the context of the session, nil if it has not ended. Its deadline
// counts from the moment itself, although the context may need a little longer to notice it.
func (s *state) stopped() error {
	if s.ctx == nil {
		return nil
	}
	reason := s.ctx.Err()
	if end, ok := s.ctx.Deadline(); reason == nil && ok && passed(end) {
		reason = context.DeadlineExceeded
	}
	if reason == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", errStopped, reason)
}

type transition func(*state) (transition, error)

// negotiate runs the protocol until the command of the client is received. One time limit covers all of it.
func negotiate(state *state) (transition, error) {
	limit := newLimit("handshake", state.opts.handshakeTimeout)

	return await(state, limit, func() (transition, error) {
		next, err := initial(state)
		for next != nil && state.command.version != protoVersion { // the command is not received yet
			next, err = next(state)
		}
		return next, err
	})
}

// initial starts protocol negotiation
func initial(state *state) (transition, error) {
	var msg authRequest

	if _, err := msg.ReadFrom(state.conn); err != nil {
		return nil, fmt.Errorf("sock read: %w", err)
	}
	if err := msg.validate(); err != nil {
		return nil, err
	}

	state.methods = msg.methods

	// The server decides which of the offered methods is used, the order of the client's list does not matter.
	for _, code := range authPriority {
		if method, ok := state.opts.auth[code]; ok && slices.Contains(state.methods, code) {
			state.method = method
			return authenticate, nil
		}
	}

	return failAuth, nil
}

func failAuth(state *state) (transition, error) {
	// If the selected METHOD is X'FF', none of the methods listed by the
	// client are acceptable, and the client MUST close the connection.
	reply := authReply{method: typeError}

	if _, err := reply.WriteTo(state.conn); err != nil {
		return nil, fmt.Errorf("sock write: %w", err)
	}

	// stop
	return nil, fmt.Errorf("%w: %v", errRejectedMethods, state.methods)
}

func authenticate(state *state) (transition, error) {
	// send chosen authenticate method
	reply := authReply{method: state.method.method()}

	if _, err := reply.WriteTo(state.conn); err != nil {
		return nil, fmt.Errorf("sock write: %w", err)
	}

	// do authentication
	conn, err := state.method.auth(state.conn)
	if err != nil {
		return nil, fmt.Errorf("authenticate: %w", err)
	}

	// Hijacks client conn (reason: protocol flow might consider encapsulation).
	// For example GSSAPI encapsulates the traffic into gssapi protocol messages unless level 0 is agreed.
	// Package user can encapsulate traffic into whatever he wants using Connect method.
	state.conn = conn

	return getCommand, nil
}

func getCommand(state *state) (transition, error) {
	var msg commandRequest

	// A command with an unknown address type is read as far as possible, and validate refuses it.
	if _, err := msg.ReadFrom(state.conn); err != nil && !errors.Is(err, errInvalidAddrType) {
		return nil, fmt.Errorf("sock read: %w", err)
	}

	state.command = msg

	if err := msg.validate(); err != nil {
		if msg.version != protoVersion {
			return nil, err // the sender does not speak SOCKS5 and would not understand a reply
		}
		return reject(state, err)
	}

	switch msg.commandType {
	case connect:
		return runConnect, nil
	case bind:
		return runBind, nil
	default: // also udpAssoc
		return reject(state, fmt.Errorf("%w: %d", errUnsupportedCommand, msg.commandType))
	}
}

func runBind(state *state) (transition, error) {
	if state.opts.listen == nil {
		return reject(state, fmt.Errorf("%w: bind without Options.Listen", ErrNotAllowed))
	}
	return defaultBind, nil
}

func runConnect(state *state) (transition, error) {
	// connect
	addrType := int(state.command.addressType) //nolint
	addr := state.command.addr
	port := int(state.command.port)

	limit := newLimit("connect", state.opts.connectTimeout)
	conn, err := awaitContext(state, limit, func(ctx context.Context) (net.Conn, error) {
		return state.opts.connect(ctx, addrType, addr, port)
	})
	if err != nil {
		return reject(state, err)
	}
	defer conn.Close() // nolint

	// The client already has this connection, the address only informs it. BIND has to fail without an address.
	reply, err := successReply(conn.LocalAddr())
	if err != nil {
		reply = replyWithoutAddress(succeeded)
	}

	if err := sendReply(state, reply); err != nil {
		return nil, err
	}

	state.stream = state.conn

	return nil, link(state, conn)
}

// statusOf returns the status that tells the client why its command is refused or has failed. Options documents
// the errors by which the package user selects it.
func statusOf(reason error) commandStatus {
	switch {
	case errors.Is(reason, errExpired):
		return ttlExpired
	case errors.Is(reason, errAccept): // the errors below are the contract of Connect and Listen, not of the listener
		return sockFailure
	case errors.Is(reason, ErrNotAllowed):
		return notAllowed
	case errors.Is(reason, ErrHostUnreachable):
		return hostUnreachable
	case errors.Is(reason, ErrConnectionRefused):
		return connectionRefused
	case errors.Is(reason, ErrNetworkUnreachable):
		return networkUnreachable
	case errors.Is(reason, ErrTTLExpired):
		return ttlExpired
	case errors.Is(reason, errUnsupportedCommand):
		return notSupported
	case errors.Is(reason, errInvalidAddrType):
		return addressNotSupported
	default:
		return sockFailure
	}
}

// reject ends the command that is refused or has failed. The reason alone decides what follows: it is reported, and
// the client gets the reply with its status, or no reply if the session is stopped or the client has left.
func reject(state *state, reason error) (transition, error) {
	if errors.Is(reason, errStopped) || errors.Is(reason, errLeft) {
		return nil, reason
	}

	state.status = statusOf(reason)

	return failCommand, reason
}

// replyWithoutAddress is a reply whose address is unknown, 0.0.0.0:0 stands for it.
func replyWithoutAddress(status commandStatus) commandReply {
	return commandReply{rep: status, addressType: ipv4, addr: net.IPv4zero.To4()}
}

// successReply is the reply to a command that has succeeded with the address addr. It fails if addr is unknown.
func successReply(addr net.Addr) (commandReply, error) {
	addrType, ip, port, err := parseAddress(addr)
	if err != nil {
		return commandReply{}, err
	}

	return commandReply{
		rep:         succeeded,
		rsv:         0,
		addressType: addrType,
		addr:        ip,
		port:        uint16(port), // nolint
	}, nil
}

// refusalTimeout limits how long a reply may take that refuses a command. RFC 1928, 6: the connection is closed no more
// than 10 seconds after the failure has been detected. It is a rule of the protocol, so no option turns it off.
const refusalTimeout = 10 * time.Second

// sendReply sends a reply to the command.
func sendReply(state *state, reply commandReply) error {
	timeout := state.opts.handshakeTimeout
	if reply.rep != succeeded && (timeout <= 0 || timeout > refusalTimeout) {
		timeout = refusalTimeout
	}

	_, err := await(state, newLimit("reply", timeout), func() (int64, error) {
		return reply.WriteTo(state.conn)
	})
	if err != nil {
		return fmt.Errorf("sock write: %w", err)
	}
	return nil
}

// failCommand sends the reply that refuses the command. Nothing follows, so the session ends and its connection is
// closed at once: the proxy does not read on.
func failCommand(state *state) (transition, error) {
	reply := commandReply{
		rep:         state.status,
		rsv:         0,
		addressType: state.command.addressType,
		addr:        state.command.addr,
		port:        state.command.port,
	}
	if !state.command.addressType.known() {
		reply = replyWithoutAddress(state.status)
	}

	return nil, sendReply(state, reply)
}

// parseAddress returns the address in the form that a reply has. An address is known only if it is a TCP address
// with a valid IP. Custom connections and listeners may have any other one, or none.
func parseAddress(addr net.Addr) (addressType, net.IP, int, error) {
	if tcp, ok := addr.(*net.TCPAddr); ok && tcp != nil {
		if ip := tcp.IP.To4(); ip != nil {
			return ipv4, ip, tcp.Port, nil
		}
		if ip := tcp.IP.To16(); ip != nil {
			return ipv6, ip, tcp.Port, nil
		}
	}
	return 0, nil, 0, fmt.Errorf("%w: %T", errUnknownAddr, addr)
}

// peers are the addresses from which BIND accepts a connection. An unspecified address (0.0.0.0 or ::)
// stands for any address.
type peers []net.IP

// expectedPeers returns the peers that the client has named in its command.
func expectedPeers(state *state) (peers, error) {
	if state.command.addressType != domainName {
		return peers{state.command.addr}, nil
	}

	name := string(state.command.addr)
	if name == "" {
		return nil, errEmptyName
	}
	if addr, err := netip.ParseAddr(name); err == nil {
		return peers{addr.AsSlice()}, nil
	}

	limit := newLimit("bind: resolve", state.opts.bindTimeout)
	addrs, err := awaitContext(state, limit, func(ctx context.Context) ([]net.IP, error) {
		return state.opts.resolve(ctx, name)
	})
	if interrupted(err) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHostUnreachable, err)
	}

	// only the client may allow any address, not an answer of the DNS: filtering resolvers answer 0.0.0.0
	addrs = slices.DeleteFunc(slices.Clone(addrs), net.IP.IsUnspecified)
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: %q has no address", ErrHostUnreachable, name)
	}

	return addrs, nil
}

func (p peers) include(addr net.Addr) bool {
	_, known, _, err := parseAddress(addr)

	return slices.ContainsFunc(p, func(ip net.IP) bool {
		return ip.IsUnspecified() || err == nil && ip.Equal(known)
	})
}

// accept returns the first connection from one of the peers and closes the others.
func (p peers) accept(ls net.Listener) (net.Conn, error) {
	for {
		conn, err := ls.Accept()
		if err != nil {
			return nil, err
		}
		if p.admit(conn) {
			return conn, nil
		}
	}
}

// admit tells whether conn comes from one of the peers. If not, or if its address panics, conn is closed.
func (p peers) admit(conn net.Conn) (admitted bool) {
	defer func() {
		if !admitted {
			_ = conn.Close()
		}
	}()

	return p.include(conn.RemoteAddr())
}

// defaultBind listens until the expected peer is there. The listener is open only as long as somebody can use it.
func defaultBind(state *state) (transition, error) {
	expected, err := expectedPeers(state)
	if err != nil {
		return reject(state, fmt.Errorf("bind peer: %w", err))
	}

	ls, err := await(state, nil, state.opts.listen)
	if err != nil {
		return reject(state, fmt.Errorf("listen: %w", err))
	}
	// A panic of the first call is repeated by every further one, so the deferred call passes it on from wherever it was.
	closeListener := sync.OnceFunc(func() { _ = ls.Close() })
	defer closeListener()

	reply, err := successReply(ls.Addr())
	if err != nil {
		return reject(state, fmt.Errorf("local bnd address: %w", err))
	}

	// send first reply
	if err := sendReply(state, reply); err != nil {
		return nil, err
	}

	// The direction from the client begins here, its data waits for the peer. A client that leaves, or whose connection
	// panics, closes the listener, and this ends accept.
	stream := readAhead(state.conn, closeListener)
	state.stream = stream

	peer, err := await(state, newLimit("bind", state.opts.bindTimeout), func() (net.Conn, error) {
		conn, err := expected.accept(ls)
		if err != nil {
			return nil, cmp.Or(stream.left(), err)
		}
		return conn, nil
	})
	if err != nil {
		return reject(state, fmt.Errorf("%w: %w", errAccept, err))
	}

	defer peer.Close() // nolint
	closeListener()

	return servePeer(state, peer)
}

// servePeer connects the client with the peer that BIND has accepted. The caller closes the peer.
func servePeer(state *state, peer net.Conn) (transition, error) {
	reply, err := successReply(peer.RemoteAddr())
	if err != nil {
		return reject(state, fmt.Errorf("remote bnd address: %w", err))
	}

	// send second reply (on connect)
	if err := sendReply(state, reply); err != nil {
		return nil, err
	}

	return nil, link(state, peer)
}

// dialFunc establishes a connection as net.Dialer.DialContext does.
type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// defaultConnect returns the function that connects by dial, which also resolves the names.
func defaultConnect(dial dialFunc) func(ctx context.Context, addressType int, addr []byte, port int) (net.Conn, error) {
	return func(ctx context.Context, addressType int, addr []byte, port int) (net.Conn, error) {
		conn, err := dial(ctx, "tcp", buildDialAddress(addressType, addr, port))
		if err != nil {
			return nil, dialError(err)
		}
		return conn, nil
	}
}

// dialError adds the reason to an error of dial if SOCKS5 has a reply for it.
func dialError(err error) error {
	var (
		reason    error
		noAddress *net.DNSError  // the name could not be resolved
		malformed *net.AddrError // the name cannot even be looked up
	)

	switch {
	case errors.As(err, &noAddress), errors.As(err, &malformed), errors.Is(err, syscall.EHOSTUNREACH):
		reason = ErrHostUnreachable
	case errors.Is(err, syscall.ECONNREFUSED):
		reason = ErrConnectionRefused
	case errors.Is(err, syscall.ENETUNREACH):
		reason = ErrNetworkUnreachable
	case isTimeout(err): // the system or the dialer has given up on an address before ConnectTimeout
		reason = ErrTTLExpired
	default:
		return err
	}

	return fmt.Errorf("%w: %w", reason, err)
}

// defaultResolve resolves the name with the resolver of the system.
func defaultResolve(ctx context.Context, name string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", name)
}

// buildDialAddress returns address in net.Dial format from SOCKS5 details.
func buildDialAddress(addressType int, addr []byte, port int) string {
	var host string
	if addressType != int(domainName) {
		host = net.IP(addr).String()
	} else {
		host = string(addr)
	}

	return net.JoinHostPort(host, strconv.Itoa(port))
}

// afterFailure is how long a session may go on after the connection to the remote server has failed.
const afterFailure = 30 * time.Second

// event is what a direction of the relaying tells its session.
type event struct {
	outcome      // what has failed, empty if nothing has
	ended   bool // the direction has ended; together with an error the session cannot go on
}

// link relays data between the client and the remote server until the data has ended in both directions.
// A side whose connection has failed has nothing more to send, and what is sent to it is dropped. Without the client
// this ends the session at once. Without the server the client still gets the rest of the answer, and the session has
// a limit. The caller closes both connections. The error is the first failure, on whatever side, that is more than
// an ordinary end, or the reason why await has given up. A panic of a direction ends the session, too, and link repeats
// it, whatever has failed before.
func link(state *state, remote io.ReadWriter) error {
	idle := newLimit("idle", state.opts.idleTimeout)

	_, err := await(state, idle, func() (struct{}, error) {
		// One channel keeps the order. Each direction has room for all its events: one failure of the server at most
		// and the end. So none is left behind when the session ends.
		events := make(chan event, 4)
		serverFailed := func(err error) { events <- event{outcome: outcome{err: err}} }
		ended := func(res outcome) { events <- event{res, true} }
		start(func() error { return upload(remote, state.stream, idle, serverFailed) }, ended)
		start(func() error { return download(state.conn, remote, idle, serverFailed) }, ended)

		var (
			cause   error
			expired <-chan time.Time
		)
		for running := 2; running > 0; {
			select {
			case e := <-events:
				err := e.result()
				if cause == nil && !ordinary(err) {
					cause = err
				}
				switch {
				case e.ended && err != nil:
					return struct{}{}, cause
				case e.ended:
					running--
				case expired == nil:
					expired = time.After(afterFailure)
				}
			case <-expired:
				return struct{}{}, cause
			}
		}

		return struct{}{}, cause
	})
	if err != nil {
		return fmt.Errorf("relay: %w", err)
	}

	return nil
}

// upload relays what the client sends, and then its end. It reads until this end also if the server takes nothing
// any more: the system destroys what the client has not received yet if the connection is closed with unread data.
// An error means that the session cannot go on: the client has failed, or errEndNotPassed.
func upload(remote io.Writer, client io.Reader, idle *limit, serverFailed func(error)) error {
	readErr, writeErr := relay(remote, client, idle)
	if readErr != nil {
		return readErr
	}
	if writeErr != nil {
		serverFailed(writeErr)
		_, err := io.Copy(io.Discard, client)
		return err
	}

	err := passEnd(remote)
	if errors.Is(err, syscall.ENOTCONN) { // the connection is broken, but its last data may still be on the way
		serverFailed(err)
		return nil
	}
	return err
}

// download relays what the remote server sends, and then its end. To the client a failure of the server is an end too.
// An error means that the session cannot go on: the client has failed, or errEndNotPassed.
func download(client io.Writer, remote io.Reader, idle *limit, serverFailed func(error)) error {
	readErr, writeErr := relay(client, remote, idle)
	if writeErr != nil {
		return writeErr
	}
	if readErr != nil {
		serverFailed(readErr)
	}
	return passEnd(client)
}

// passEnd ends the stream to one side after the other one has finished sending. Its errors match errEndNotPassed.
func passEnd(to io.Writer) error {
	if err := closeWrite(to); err != nil {
		return fmt.Errorf("%w: %w", errEndNotPassed, err)
	}
	return nil
}

// ordinary tells whether err is a part of an ordinary end of a session. It is if a side is just not there any more,
// or if the end of a stream cannot be passed on, whatever the reason is.
func ordinary(err error) bool {
	return err == nil || slices.ContainsFunc([]error{
		errEndNotPassed,
		io.ErrUnexpectedEOF, // no proper end, as TLS without its closing message or a part of a GSSAPI message
		io.ErrClosedPipe,
		net.ErrClosed,
		syscall.ECONNRESET,
		syscall.ECONNABORTED,
		syscall.EPIPE,
		syscall.ENOTCONN,
		syscall.ETIMEDOUT, // the system has given up, the other side does not answer
	}, func(reason error) bool { return errors.Is(err, reason) })
}

// relay copies data from src to dst until src ends or one of them fails. It returns the error of the one that
// has failed, nil for the end of src.
func relay(dst io.Writer, src io.Reader, idle *limit) (readErr, writeErr error) {
	// Counting bytes and noting errors costs the zero-copy path of io.Copy between TCP connections. Its progress could
	// be seen only by interrupting it with read deadlines, which would replace the ones that the package user has set.
	if idle == nil && copiesItself(dst) {
		_, err := io.Copy(dst, src)
		if err == nil {
			return nil, nil
		}
		// The error does not tell the side. A connection that has failed refuses even an empty Write.
		if _, refused := dst.Write(nil); refused != nil {
			return nil, err
		}
		return err, nil
	}

	to := &notingWriter{Writer: dst}
	if idle != nil {
		to.Writer, src = activeWriter{dst, idle}, activeReader{src, idle}
	}

	_, err := io.Copy(to, src)
	if to.err != nil {
		return nil, to.err
	}
	return err, nil
}
