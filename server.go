package proxyme

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"time"
)

var errNoAuthMethod = errors.New("none of SOCKS5 authenticate method are specified")

// Time limits that apply when the corresponding field of Options is zero.
const (
	DefaultHandshakeTimeout = 30 * time.Second
	DefaultConnectTimeout   = 30 * time.Second
	DefaultBindTimeout      = 2 * time.Minute
	DefaultIdleTimeout      = time.Hour
)

// GSSAPI provides contract to implement GSSAPI boilerplate.
//
// Until the client has got the agreed protection level, any non-nil error of these methods refuses it: the client gets
// the message X'01' X'FF' of RFC 1961 and nothing after it, no other method is called, and onError of Handle gets
// the error. An output that is too long for a message does the same. Later an error of Encode or Decode
// fails the Write or Read of the client connection: the session ends, onError gets the error, and the client gets
// no message about it.
//
// An object serves one client and needs no locking: its methods are called one after another, never two at a time.
// This also holds while data is relayed in both directions, when Encode and Decode are called in any order and from
// different goroutines. What a method returns is copied before the next call, so it may be in the same memory
// each time.
//
// No limit stops a running method, so each of them has to limit its own time, see Options. Handle does not wait for
// the methods when a limit expires or its context ends: a call may still be running after Handle has returned, and
// a call may even begin then. So do not release a native security context right after Handle. Tie its life to the
// object instead: release it by runtime.AddCleanup on the object, and call runtime.KeepAlive on the object at the end
// of each method that uses the context.
type GSSAPI interface {
	// AcceptContext accepts the next authentication token of the client, as gss_accept_sec_context() does, and is
	// called once for each of them. An implementation keeps the context between the calls: the first one starts with
	// GSS_C_NO_CONTEXT. For portability, verifier_cred_handle is set to GSS_C_NO_CREDENTIAL to specify default
	// credentials (for acceptor usage).
	//
	// Only complete decides whether the client is authenticated, outputToken does not matter for this:
	//   - true finishes the authentication (GSS_S_COMPLETE). Return it only when the client is authenticated.
	//     AcceptContext is not called again.
	//   - false continues it (GSS_S_CONTINUE_NEEDED). AcceptContext is called again with the next token of the client,
	//     also if outputToken is empty. The number of calls has no limit, but Options.HandshakeTimeout limits the time.
	//
	// In both cases the client gets outputToken. If it is empty, the client gets a token of zero length.
	//
	// A non-nil err refuses the client, and the other results are ignored.
	//
	// The other methods of GSSAPI are called only after complete has been true.
	//
	// token (input/output) must be less than 2^16 bytes
	AcceptContext(token []byte) (complete bool, outputToken []byte, err error)

	// AcceptProtectionLevel adjusts protection level.
	// The default value of quality of protection shall be specified, and
	// the use of conf_req_flag shall be as determined by the previous
	// subnegotiation step.  If protection level 1 is agreed then
	// conf_req_flag MUST always be FALSE; if protection level 2 is agreed
	// then conf_req_flag MUST always be TRUE; and if protection level 3 is
	// agreed then conf_req is determined on a per-message basis by client
	// and server using local configuration.
	//
	// The security context protection level sent by client and server must
	// be one of the following values (byte):
	//         1 required per-message integrity
	//         2 required per-message integrity and confidentiality
	//         3 selective per-message integrity or confidentiality based on
	//           local client and server configurations
	//
	// lvl is the level that the client offers, it can also be 0. The returned level is the agreed one, and only it
	// decides how the session goes on after the client has got it, in any case through Encode:
	//   - 0 means no protection. The command, the replies and the data of both directions are in plain text, and
	//     Encode and Decode are not called any more.
	//   - Any other value means that all of this is encapsulated by Encode and Decode.
	//
	// An implementation that demands protection has to return an error for a level that is too low. To return
	// the level that the client offers leaves the decision to the client.
	//
	// RFC 1961 does not know level 0, it is needed for curl. curl offers 1 or 2 if its mechanism can protect data, and
	// nevertheless works only if the returned level is 0. So to serve curl, return 0 for these offers too. This
	// takes the protection from every other client that gets the same answer.
	AcceptProtectionLevel(lvl byte) (byte, error)

	// The token is produced by encapsulating an octet containing the
	// required protection level using gss_seal()/gss_wrap() with conf_req
	// set to FALSE.  The token is verified using gss_unseal()/
	// gss_unwrap().
	// For TCP and UDP clients and servers, the GSS-API functions for
	// encapsulation and de-encapsulation shall be used by implementations -
	// i.e. gss_seal()/gss_wrap(), and gss_unseal()/ gss_unwrap().

	// Encode produces output token signing/encrypting the data based on protection level.
	// It gets at most 32 KB of data at once, and the output must be less than 2^16 bytes.
	Encode(data []byte) (output []byte, err error)

	// Decode verifies/decrypts token and returns payload.
	Decode(token []byte) (data []byte, err error)
}

// Options configures the SOCKS5 protocol handler.
//
// AllowNoAuth, Authenticate and GSSAPI enable the authentication methods, at least one of them is required.
// If a client offers several enabled methods, the server uses the first of them in this order, whatever the order
// of the client is:
//  1. GSSAPI
//  2. username/password (Authenticate)
//  3. no authentication (AllowNoAuth)
//
// There is no second try: a client that the chosen method refuses is not asked for another one.
// A client that offers GSSAPI without being able to use it, for example without a Kerberos ticket, fails if GSSAPI
// is enabled, also if AllowNoAuth is set.
//
// The fields of type time.Duration limit how long the phases of a session may last. Zero means
// the default value, a negative value turns the limit off. An expired limit is reported to onError
// of Handle by an error that matches os.ErrDeadlineExceeded.
//
// A limit and the end of the context of HandleContext only end the wait for a function of the program: Handle returns,
// but the function goes on in its own goroutine until it returns by itself. So each of these functions has to limit
// its own time. The wait for them is limited by:
//   - HandshakeTimeout and the context for Authenticate, for the function GSSAPI and for the methods of the object that
//     it returns, as long as the client authenticates
//   - only the context for Connect and Listen
//
// The functions do not get the client as an argument. For rules that depend on the client call New for each
// connection: Authenticate keeps a copy of the username in a variable, and Connect reads it there. Authenticate has
// always returned before Connect is called, so this needs no lock. The example RulesForEachClient shows it.
type Options struct {
	// AllowNoAuth if set to true, enables the 'NO AUTHENTICATION REQUIRED' method,
	// allowing clients to connect without authentication. It lets in every client that offers this method and
	// no other enabled one, whatever else is enabled. Leave it off to demand authentication.
	// OPTIONAL, default disabled.
	AllowNoAuth bool

	// Authenticate If provided, enables USERNAME/PASSWORD authentication. This function
	// checks user credentials and returns an error if authentication fails, causing the
	// client to receive a DENIED status. Compare the password in constant time, and copy the username to keep it.
	// It is not called for an empty username or an empty password: RFC 1929 does not allow them, and the client is
	// refused with the same status.
	// OPTIONAL, default disabled.
	Authenticate func(username, password []byte) error

	// GSSAPI enables GSS-API authentication method.
	// This func is called for each client that authenticates by GSSAPI and returns an object of its own for each of
	// them, never the same one for two clients: an object holds the security context of its client, and only the calls
	// for one client come one after another. If it returns an error, the client is refused at once with the same message
	// as after an error of the methods of GSSAPI, and onError of Handle gets the error.
	// OPTIONAL, default disabled.
	GSSAPI func() (GSSAPI, error)

	// Connect establishes tcp sock connection to remote server. If not specified, default connect
	// will be used that just use net.Dial to remote server.
	//
	// Specify Connect to set up limits/timeouts on connections, create custom dns resolvers,
	// specific connections to remote server. ConnectTimeout does not apply to this function.
	// If the context of HandleContext ends while Connect is running, the session does not wait
	// for it, and a connection that it returns later is closed.
	//
	// When the client has finished sending, the connection is ended in this direction by its method
	// CloseWrite() error, as *net.TCPConn has it. If it has no such method, for example in a struct
	// that embeds net.Conn, or the method returns an error, the connection is closed instead, and the client
	// loses what the server has not sent yet.
	//
	// The connection may have any local address. The client gets it in the reply if it is a *net.TCPAddr with
	// a valid IP. Any other address, or none, is unknown to the client: the reply is the same X'00' (succeeded)
	// with 0.0.0.0:0, and the session goes on as usual.
	//
	// Connect SHOULD return one the following errors: ErrNotAllowed, ErrHostUnreachable, ErrNetworkUnreachable,
	// ErrConnectionRefused, ErrTTLExpired. Errors of net.Dialer are none of them, so a function that uses it has to
	// translate them, a timeout into ErrTTLExpired. According to this errors Server responds corresponding reply status:
	//  o  X'00' succeeded  <- Connect returns no errors
	//  o  X'01' general SOCKS server failure <- Connect returns other errors
	//  o  X'02' connection not allowed by ruleset
	//  o  X'03' Network unreachable
	//  o  X'04' Host unreachable
	//  o  X'05' Connection refused
	//  o  X'06' TTL expired
	//
	// The default connect reports its failures by the same errors: ErrHostUnreachable also if a domain name cannot be
	// resolved, ErrTTLExpired if an address does not answer in its share of ConnectTimeout or the system gives up
	// because nobody answers.
	//
	// To forbid addresses, check them in Control of net.Dialer: it gets the address after DNS, while a check of addr
	// does not see where a domain name leads.
	//
	// addressType here is type of addr in terms of SOCKS5 RFC1928, it's guarantee that value will be on of those:
	// o  ATYP   address type of following address
	//    o  IP V4 address: X'01' -> addr contains net.IP
	//    o  DOMAINNAME: X'03'    -> addr contains domain name
	//    o  IP V6 address: X'04' -> addr contains net.IP
	// OPTIONAL
	Connect func(addressType int, addr []byte, port int) (net.Conn, error)

	// Listen returns listener to accept incoming connections for protocol BIND operation:
	// incoming traffic from outside to client sock.
	// If not specified the SOCKS5 BIND operation will be rejected with notAllowed status, and onError of Handle gets
	// an error that matches ErrNotAllowed.
	//
	// An error of Listen selects the reply as an error of Connect does: ErrNotAllowed, ErrNetworkUnreachable,
	// ErrHostUnreachable, ErrConnectionRefused and ErrTTLExpired, also wrapped ones, have the statuses that Connect lists,
	// every other error gives X'01' (general failure). Errors of the listener itself are not looked up there: if Accept
	// fails, the second reply is always X'01'.
	//
	// BIND accepts only a peer whose IP address is the one that the client has named in its request (DST.ADDR),
	// the port is not compared. Connections from other addresses are closed, and BIND goes on waiting.
	// A client that does not know the address sends 0.0.0.0 or ::, this turns the check off for its request.
	// A domain name stands for all its addresses. It is resolved before Listen is called, by the resolver
	// of the system, also if Connect is specified. If it has no address, the client gets
	// the reply X'04' (host unreachable).
	//
	// The first reply tells the client where the peer has to connect: the address that Addr() of the listener returns,
	// unchanged. It has to be one that the peer can reach, the proxy neither checks nor replaces it. A listener on all
	// addresses, for example of net.Listen("tcp", ":0"), returns 0.0.0.0 or ::, so the client gets zeros and has to know
	// the address itself. To report a usable one, for example the external address of a proxy behind NAT, wrap
	// the listener in a type whose Addr() returns it as a *net.TCPAddr. If NAT changes the port, Addr()
	// has to name the external port. README.md has an example.
	//
	// The listener is closed as soon as the peer is accepted, before the client gets the second reply. While BIND
	// waits for the peer, the proxy reads from the client. If the client closes its connection, the wait ends at once:
	// the listener and the client connection are closed, and onError of Handle gets the error of this Read, io.EOF
	// for an ordinary end. Any other failure of the Read does the same. So a deadline that the client connection sets
	// itself, for example for each Read, also applies to the wait and has to be longer than the peer may need.
	//
	// A client that ends only its sending direction looks the same as one that has closed the connection. If it has
	// sent nothing before, it loses BIND, so it must keep this direction open until the second reply, even if it only
	// wants to receive. Data that the client sends during the wait is passed on to the peer, up to 64 KB of it is
	// held by the proxy until then. After such data the proxy does not notice that the client leaves, and the wait
	// ends at the latest with BindTimeout.
	//
	// Close of the listener has to wake a waiting Accept, as Close of net.Listener does. If it panics without doing so,
	// the panic reaches the caller of Handle only when BindTimeout expires or the context of HandleContext ends,
	// and never if there is neither.
	//
	// What Connect says about CloseWrite also holds for the connections that the listener accepts. What it says about
	// an unknown address does not: BIND exists to tell the client the addresses of the listener and of the peer,
	// so without one of them it fails with X'01' (general failure) in the reply that would name it.
	// OPTIONAL.
	Listen func() (net.Listener, error)

	// HandshakeTimeout limits the time from the start of Handle until the client has sent its
	// complete command: greeting, authentication and command together. It also limits how long
	// the client may take to accept each reply to the command. When it expires, the client
	// connection is closed.
	//
	// A reply that refuses a command, which also the second reply of BIND can be, takes at most 10 seconds, including
	// the wait for GSSAPI.Encode. RFC 1928 demands this, so a longer HandshakeTimeout does not extend it, and
	// a negative one does not turn it off. A shorter HandshakeTimeout applies to this reply, too.
	// OPTIONAL, default DefaultHandshakeTimeout.
	HandshakeTimeout time.Duration

	// ConnectTimeout limits the default connect, name resolution included. When it expires,
	// the client gets the reply X'06' (TTL expired). It does not apply if Connect is specified.
	//
	// If a domain name has several addresses, net.Dialer divides the time between them, so a silent address does not
	// keep it from the next one. An address gets at least 2 seconds, so a silent one can take all of a ConnectTimeout
	// that is not longer. The time to divide ends with the context of HandleContext if its deadline is earlier. If
	// the limit is turned off and the context has no deadline, only the system limits how long an address is tried.
	// OPTIONAL, default DefaultConnectTimeout.
	ConnectTimeout time.Duration

	// BindTimeout limits how long BIND waits for the expected peer after the first reply. Connections from
	// other addresses do not extend it. When it expires, the listener is closed and the client gets
	// a second reply X'06' (TTL expired), then its connection is closed. If the client has named the peer
	// by a domain name, resolving it before the first reply has a limit of the same length, and the client gets
	// the only reply X'06'.
	// OPTIONAL, default DefaultBindTimeout.
	BindTimeout time.Duration

	// IdleTimeout limits how long a session may relay no byte in either direction. Bytes in one
	// direction are enough to keep the session. Data is relayed in portions of up to 32 KB, and a portion
	// that the receiving side is slow to accept counts when all of it is accepted.
	// When it expires, both connections are closed.
	//
	// After the connection to the remote server has failed, a session lasts at most 30 seconds more, see Handle.
	// A shorter IdleTimeout also applies then. Data of the client that is dropped because the server
	// does not take it any more is not relayed and does not keep the session.
	//
	// It is also the only limit for a session where one side has finished sending and the other one is silent,
	// as long as no connection has failed.
	// TCP does not show whether a side that has finished sending still reads, so a session whose client has
	// gone stays until the server sends something, closes its connection or this limit expires.
	//
	// If it is turned off, plain TCP connections are relayed without copying data through the memory
	// of the process where the system supports it.
	// OPTIONAL, default DefaultIdleTimeout.
	IdleTimeout time.Duration
}

// New creates and returns a new object implemented the SOCKS5 protocol handler configured with the provided options.
//
// This function sets up the necessary components for handling the SOCKS5 protocol, including authentication methods,
// command handlers (such as CONNECT and BIND), and connection timeout settings. The returned SOCKS5 instance is not
// a server itself, but a protocol handler that can be used to manage SOCKS5 operations on an existing TCP connection.
//
// Parameters:
//
//	opts - Options: A struct containing configuration options for the SOCKS5 protocol handler. This includes
//	       custom authentication methods, custom CONNECT and BIND command handlers, and connection timeout settings.
//
// Returns:
//
//	SOCKS5 - An instance of the SOCKS5 struct, configured based on the provided options. This instance is used to handle
//	         the SOCKS5 protocol on a specific connection through its Handle method.
//	error - An error if the SOCKS5 handler cannot be created due to invalid configuration or setup issues.
//
// Call Handle of the returned object in a goroutine of its own for each client. The example of the package is
// a complete server.
func New(opts Options) (*SOCKS5, error) {
	// set up allowed authentication methods
	auth, err := getAuthHandlers(opts)
	if err != nil {
		return nil, err
	}

	// set up CONNECT command callback
	connectFn := defaultConnect(new(net.Dialer).DialContext)
	connectTimeout := cmp.Or(opts.ConnectTimeout, DefaultConnectTimeout)
	if opts.Connect != nil {
		// use custom fn, it sets its own limits
		connectTimeout = 0
		connectFn = func(_ context.Context, addressType int, addr []byte, port int) (net.Conn, error) {
			return opts.Connect(addressType, addr, port)
		}
	}

	return &SOCKS5{
		auth:             auth,
		listen:           opts.Listen,
		connect:          connectFn,
		resolve:          defaultResolve,
		handshakeTimeout: cmp.Or(opts.HandshakeTimeout, DefaultHandshakeTimeout),
		connectTimeout:   connectTimeout,
		bindTimeout:      cmp.Or(opts.BindTimeout, DefaultBindTimeout),
		idleTimeout:      cmp.Or(opts.IdleTimeout, DefaultIdleTimeout),
	}, nil
}

func getAuthHandlers(opts Options) (map[authMethod]authHandler, error) {
	res := make(map[authMethod]authHandler)

	if opts.AllowNoAuth {
		// enable no authenticate method
		res[typeNoAuth] = &noAuth{}
	}
	if opts.Authenticate != nil {
		// enable username/password method
		res[typeLogin] = &usernameAuth{
			authenticator: opts.Authenticate,
		}
	}
	if opts.GSSAPI != nil {
		// enable gssapi interface
		res[typeGSSAPI] = &gssapiAuth{
			gssapi: opts.GSSAPI,
		}
	}

	if len(res) == 0 {
		return nil, errNoAuthMethod
	}

	return res, nil
}

// Handle initiates and processes the SOCKS5 protocol over the given connection and closes it: when Handle returns,
// conn is closed, whatever has ended the session. A client that is refused gets a reply first: if Write of conn
// succeeds, the whole reply has been handed to conn before it is closed. This does not guarantee the delivery:
// the proxy reads nothing more after a refusal, and a client that has sent data which the proxy has not read may lose
// the reply.
//
// Handle calls Close of conn exactly once and does not report its error. The caller may close conn again after
// the return, this disturbs nothing.
//
// A panic in code of the package user reaches the caller of Handle with its value, in whatever goroutine the code has
// run: in the functions of Options, the methods of GSSAPI, conn, the connections of Options.Connect and the listener,
// the listener itself and onError. Such a panic ends the session. Before the panic goes on, conn, the remote connection
// and the listener are closed by one call of Close each, as far as the session has them, also if one of these calls
// panics. onError is not called for such a session, unless the panic is its own. Of several panics the caller gets one.
// A panic in an operation that Handle does not wait for any more, because the session has ended or a time limit has
// expired, is dropped: no caller is left who could recover from it. This includes Close of a connection or a listener
// that arrives too late.
//
// This function manages all stages of the SOCKS5 protocol, including:
//   - Initial handshake and authentication (if required).
//   - Handling the client commands CONNECT and BIND.
//   - Establishing connections with the target server and facilitating data exchange
//     between the client and the remote server.
//
// A command that cannot be carried out is refused: the client gets exactly one reply with the first reason that
// applies, and neither Options.Connect nor Options.Listen is called. The reasons in their order:
//   - X'08' address type not supported: the address type is unknown. The reply names the address 0.0.0.0:0, in the
//     other cases it repeats the address of the command.
//   - X'01' general failure: the reserved byte is not 0.
//   - X'07' command not supported: UDP ASSOCIATE or an unknown command.
//   - X'02' not allowed: BIND without Options.Listen.
//   - X'04' host unreachable: the domain name is empty.
//   - X'01' general failure: CONNECT to port 0. BIND accepts port 0, because it does not compare the port.
//
// A command whose version is not 5 gets no reply, because its sender does not speak SOCKS5. Neither does a request
// of username and password whose version is not 1.
//
// Each direction is relayed until its own end: when one side has finished sending, the other one gets
// the end of the stream and can still send. The session ends when both sides have finished. Read and Write of conn
// run at the same time then, and also while BIND waits for its peer, see Options.Listen.
//
// A connection fails when writing to it fails or when reading from it fails with anything but the end of the stream.
//   - If the connection to the client fails, the session ends at once.
//   - If the connection to the remote server fails, the client still gets everything that has arrived from the server,
//     and then the end of the stream. A server may answer and close before it has read the whole request, and closing
//     the client connection while the client is sending would destroy the end of this answer. So the proxy goes on
//     reading from the client and drops what the server does not take. The session ends when the client has finished
//     sending and has got the answer, at the latest 30 seconds after the failure. So it may outlive its server
//     by this time. The end of the context and Options.IdleTimeout can end it earlier and are reported as always,
//     then instead of the failure.
//
// Clients and servers leave every day, so a side that is just gone is an ordinary end: the error of its connection
// matches io.ErrUnexpectedEOF, io.ErrClosedPipe, net.ErrClosed or one of ECONNRESET, ECONNABORTED, EPIPE, ENOTCONN
// and ETIMEDOUT of package syscall. Any other failure has cut the session off, for example a deadline that
// a connection sets itself or an error of GSSAPI.Decode. The first such failure of a session, on whatever side, is
// reported to onError, once and after both connections have been closed.
//
// To pass the end on to the client, conn needs a method CloseWrite() error, as *net.TCPConn has it. Without
// the method, or if it returns an error, the session ends as soon as the remote server has finished sending or its
// data has come to an end after a failure. A client that is still sending at this moment may lose the end of the data.
// This is not reported to onError.
//
// Parameters:
//
//	conn - io.ReadWriteCloser: The TCP connection over which the SOCKS5 protocol is handled.
//	       The connection should be open when passed to this function. It belongs to Handle from then on
//	       and is closed when Handle returns.
//	onError - func(error): A callback function that is invoked if an error occurs during
//	         the handling of the SOCKS5 protocol. The error is passed to this function for
//	         logging or handling purposes. Use nil here if it doesn't need.
//	         It is called after the session has ended and its connections have been closed, so a slow onError
//	         delays neither a reply nor the closing, only the return of Handle.
//	         Every refused client is reported, also one whose command is not supported or not offered.
//	         A session has at most one error, or two if a command is refused or has failed and the client cannot
//	         get the reply: first the reason, then the error of sending the reply.
//	         The text of the error may contain the domain name that the client has sent, with any bytes in it,
//	         also a line break that forges a line of the log. Whoever writes the log has to escape it,
//	         for example by the verb %q.
//	         Until relaying begins, a client that leaves between two messages of the protocol is
//	         reported by an error that matches io.EOF, a client that leaves inside a message by
//	         one that matches io.ErrUnexpectedEOF. While data is relayed, a side that leaves is not reported.
//
// Handle is HandleContext with a context that never ends.
func (s SOCKS5) Handle(conn io.ReadWriteCloser, onError func(error)) {
	s.HandleContext(context.Background(), conn, onError)
}

// HandleContext does the same as Handle until ctx ends. When ctx ends, in whatever phase the session is,
// the client connection, the remote connection and the BIND listener are closed without a further reply
// to the client, onError is called once with an error that matches ctx.Err(), and HandleContext returns.
// If the client connection fails at the same moment, onError gets one of the two errors.
// If ctx has already ended, nothing is read from the client. After HandleContext has returned,
// the end of ctx has no effect.
//
// conn does not need to support deadlines, but its Close must unblock a running Read and Write,
// as Close of net.Conn does.
func (s SOCKS5) HandleContext(ctx context.Context, conn io.ReadWriteCloser, onError func(error)) {
	// A panic passes this by: its session has nothing to report.
	errs := run(&state{opts: s, ctx: ctx, conn: conn})
	if onError == nil {
		return
	}
	for _, err := range errs {
		onError(err)
	}
}

// run carries the session from its first message to its end and closes the client connection, also if a function of
// the package user panics. It returns the errors on the way in their order, the last one may have ended the session.
func run(state *state) (errs []error) {
	defer state.conn.Close() // nolint // the connection itself, authentication replaces state.conn

	for next := transition(negotiate); next != nil; {
		var err error
		if next, err = next(state); err != nil {
			errs = append(errs, err)
		}
	}

	return errs
}
