# Proxyme SOCKS5 server

[![Go Report Card](https://goreportcard.com/badge/github.com/dblokhin/proxyme)](https://goreportcard.com/report/github.com/dblokhin/proxyme)
[![GoDoc](https://godoc.org/github.com/dblokhin/proxyme?status.svg)](https://godoc.org/github.com/dblokhin/proxyme)

Proxyme is a Go package for the server side of SOCKS5. Your program accepts the connections, the package carries
the session of each client. It is written in pure Go and has no dependencies, only its own tests have some.

## Project Status
This project is currently **active** and maintained. We aim to continually improve its performance and feature set. 
Feedback and contributions are greatly appreciated!

## Features
| Specification                   | Supported                                                                                               | Not supported     |
|---------------------------------|---------------------------------------------------------------------------------------------------------|-------------------|
| RFC 1928, SOCKS5                | CONNECT, BIND; IPv4 and IPv6 addresses, domain names                                                    | UDP ASSOCIATE     |
| RFC 1929, username and password | the whole method, your function checks the credentials                                                  |                   |
| RFC 1961, GSSAPI                | the negotiation and, unless level 0 (no protection) is agreed, the encapsulation of everything after it | protection of UDP |

- A client that asks for UDP ASSOCIATE gets the reply "command not supported". The command may be implemented in
  the future.
- For GSSAPI the package reads and writes the messages of RFC 1961. The security mechanism itself, such as Kerberos,
  and the protection of the data are the work of your implementation of the `GSSAPI` interface, the package has none.
- If `AcceptProtectionLevel` of your `GSSAPI` returns 0, everything after the authentication is in plain text. RFC 1961
  does not know this level, curl needs it. To demand protection, return an error for a level that is too low, not
  the level that the client offers.
- Functions of your own can make the connection for [CONNECT](#connect) and provide the listener for [BIND](#bind).
- Every phase of a session has a [time limit](#time-limits-and-stopping) by default, and a context can stop a session
  at any moment.
- One side can [finish sending](#finishing-in-one-direction) and still receive the rest of the answer.
- A client whose command cannot be carried out gets a reply with the reason. The documentation of `Handle` lists
  the reasons and their order.

## Getting Started
The package needs Go 1.26 or newer:
```sh
go get github.com/dblokhin/proxyme
```

This program is a proxy for many clients at once:
```go
package main

import (
	"log"
	"net"
	"time"

	"github.com/dblokhin/proxyme"
)

func main() {
	socks5, err := proxyme.New(proxyme.Options{
		AllowNoAuth: true, // everybody who reaches the address below may use the proxy
	})
	if err != nil {
		log.Fatal(err)
	}

	ls, err := net.Listen("tcp", "127.0.0.1:1080")
	if err != nil {
		log.Fatal(err)
	}

	for {
		conn, err := ls.Accept()
		if err != nil {
			// for example too many open files: the sessions that are running go on
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}

		// Handle closes conn
		go socks5.Handle(conn, func(err error) {
			// %q, because the error may contain a domain name that the client has sent, with a line break in it
			log.Printf("%s: %q", conn.RemoteAddr(), err)
		})
	}
}
```

Try it with `curl --socks5 127.0.0.1:1080 https://example.com`.

The program listens only on the local machine, because it lets in everybody. Before you open it to a network, enable
[authentication](#authentication) and turn `AllowNoAuth` off.

### Authentication
`GSSAPI`, `Authenticate` and `AllowNoAuth` of `Options` enable the methods, at least one of them is required. If a client
offers several enabled methods, the server uses the first of them in this order, whatever the order of the client is:

1. GSSAPI
2. Username/Password
3. No authentication

- There is no second try. A client that the chosen method refuses, for example for a wrong password, is not let in by
  another method in the same session.
- `AllowNoAuth` lets in every client that offers "no authentication" and no other enabled method, whatever else is
  enabled. Leave it off to demand authentication.
- Some clients offer GSSAPI even if they cannot use it, for example curl with Kerberos support but without a ticket.
  If `GSSAPI` is enabled, it is chosen for them and they fail, also if `AllowNoAuth` is on. Such a client must not
  offer GSSAPI, for curl with a username and password this is the option `--socks5-basic`.

### Rules for each client
The functions of `Options` do not get the client as an argument. For rules that depend on the client call `New` for each
connection. Then the functions serve this client alone and share what they know about it:
```go
var user string // set by Authenticate, which always ends before Connect is called

socks5, err := proxyme.New(proxyme.Options{
	Authenticate: func(username, password []byte) error {
		if err := authenticate(username, password); err != nil {
			return err
		}
		user = string(username) // a copy
		return nil
	},
	Connect: func(addressType int, addr []byte, port int) (net.Conn, error) {
		if !allowed(user, conn.RemoteAddr()) {
			return nil, fmt.Errorf("%w: %q from %s", proxyme.ErrNotAllowed, user, conn.RemoteAddr())
		}
		return dial(ctx, addressType, addr, port)
	},
})
```

`authenticate`, `allowed` and `dial` are functions of your program. [example_rules_test.go](example_rules_test.go) is
the whole program. It shows what they have to care about:

- `authenticate` compares the password in constant time. The username is kept as a copy.
- `dial` uses the context of the session and has a limit of its own, because `ConnectTimeout` does not apply to
  a function in `Options.Connect`.
- Addresses are checked in `Control` of `net.Dialer`. It gets every address after DNS, so a domain name cannot hide
  a private one.
- The errors of `net.Dialer` are translated into those of the package, a timeout into `ErrTTLExpired`. For any other
  error the client gets only "general failure".

### Time limits and stopping
Every phase of a session is limited. Zero means the default value, a negative value turns the limit off.

| `Options` field    | Limits                                                                     | Default    |
|--------------------|----------------------------------------------------------------------------|------------|
| `HandshakeTimeout` | greeting, authentication and command together; accepting each reply to it  | 30 seconds |
| `ConnectTimeout`   | connecting to the remote server, unless `Connect` is specified             | 30 seconds |
| `BindTimeout`      | waiting for the expected peer of BIND; before that, resolving its name     | 2 minutes  |
| `IdleTimeout`      | relaying while no data passes in either direction                          | 1 hour     |

An expired limit is reported to `onError` by an error that matches `os.ErrDeadlineExceeded`.

A reply that refuses a command takes at most 10 seconds, as RFC 1928 demands. A shorter `HandshakeTimeout` applies to it,
too, but a longer one or one that is turned off does not extend these 10 seconds.

If a domain name has several addresses, `ConnectTimeout` is divided between them, so a silent address does not keep
the proxy from the next one. An address gets at least 2 seconds, so a limit that is not longer leaves no time for
a second one.

A limit does not stop a function of your own, it only lets `Handle` return while the function goes on in its goroutine.
So each function has to limit its own time. This is how long `Handle` waits for it:

| Function                                                         | The wait ends with                      |
|------------------------------------------------------------------|-----------------------------------------|
| `Authenticate`, `GSSAPI` and its methods during authentication   | `HandshakeTimeout`, end of the context  |
| `Connect`, `Listen`                                              | only the end of the context             |

`HandleContext` works as `Handle` and also closes the connections of the session and returns when its context ends:
```go
socks5.HandleContext(ctx, conn, onError)
```

### Closing the connection and errors
The client connection belongs to `Handle`: when `Handle` or `HandleContext` returns, it is closed, whatever has ended
the session. Closing the connection once more after the return does no harm.

A client that is refused gets a reply before: if `Write` of the connection succeeds, the whole reply has been handed to
the connection before it is closed. This does not guarantee the delivery. The proxy reads nothing more after a refusal,
and a client that has sent data which the proxy has not read may lose the reply.

`onError` gets what has gone wrong, `nil` in its place turns the reports off. Every refused client is reported, also one
that asks for UDP ASSOCIATE or for BIND without `Options.Listen`. If a command is refused and the reply cannot be sent,
`onError` is called twice: first with the reason, then with the error of sending. While data is relayed, a client or a server
that is just gone, for example after a reset of the connection, is an ordinary end and is not reported. Any other failure
has cut the session off, for example a deadline that a connection sets itself or a GSSAPI message that cannot be decoded.
`onError` gets the first such failure, on whatever side, when the session has ended. If the context or `IdleTimeout` ends
the session before, `onError` gets only their error. All calls come after the connections have been closed, so a slow
`onError` delays neither a reply nor the closing.

A panic in your code, in a function of `Options`, a method of GSSAPI, a connection, a listener or `onError`, does not end
the process if you recover from it around `Handle`: it arrives there with its value, in whatever goroutine the code has
run. By then the connections and the listener of the session have been closed, and `onError` is not called for it.
If `Handle` does not wait for the function any more, for example after an expired limit, the panic is dropped.

The text of an error may contain the domain name that the client has sent, with any bytes in it. The name
`x\nFORGED LINE` with a real line break adds a line to your log if you print the error with `%v`. The package does not
refuse such names, so escape the error when you write it, for example with `%q` as in the program above.

### CONNECT
By default the proxy connects to every destination that it can reach itself, also in its own network. `Options.Connect`
replaces this, for example to allow only some destinations, to resolve names in another way or to go through a tunnel.
It has to limit its time itself, and its errors, such as `ErrNotAllowed`, select the reply that the client gets.
[Rules for each client](#rules-for-each-client) shows such a function.

The connection that it returns may have any local address. If it is not a TCP address with a valid IP, the client gets
`0.0.0.0:0` in the successful reply.

### BIND
BIND lets the client receive one connection from a peer. It is off until `Options.Listen` provides the listener, and
a client that asks for it then gets the reply "not allowed". An error of `Listen`, such as `ErrNotAllowed`, selects
the reply in the same way as an error of `Connect`.

#### The expected peer
Only the host that the client has named in its request may connect. The IP address of the peer is compared, its port is
not, so the request may also name port 0. Connections from other addresses are closed while BIND goes on waiting.
The address `0.0.0.0` or `::` turns the check off for this request. A domain name is resolved by the proxy itself with
the resolver of the system, also if `Connect` is specified.

#### The address that BIND reports
The first reply to BIND tells the client where the peer has to connect. It names the address that `Addr()` of
the listener from `Options.Listen` returns, unchanged. This has to be an address that the peer can connect to: the proxy
neither checks nor replaces it.

- A listener on all addresses, for example from `net.Listen("tcp", ":0")`, returns `0.0.0.0` or `::`. The client then
  gets zeros and has to know the address of the proxy itself.
- To report a usable address, for example the external one of a proxy behind NAT, wrap the listener. `Addr()` has to
  return a `*net.TCPAddr`:
```go
type externalListener struct {
	net.Listener
	ip net.IP // the external address, for example 203.0.113.4
}

func (l externalListener) Addr() net.Addr {
	return &net.TCPAddr{IP: l.ip, Port: l.Listener.Addr().(*net.TCPAddr).Port}
}
```
- If NAT changes the port, `Addr()` has to name the external port and not the one of the listener.

#### Waiting for the peer
The listener is closed as soon as the expected peer is accepted. It is also closed, together with the client connection,
when the client leaves while BIND waits: the proxy reads from the client during the wait, and `onError` gets the error
of this read, `io.EOF` for an ordinary end. When BIND fails after its first reply for another reason, the client gets
the second reply before its connection is closed.

- A client that ends only its sending direction (TCP half-close) looks the same as one that has left. If it has sent
  nothing before, it loses BIND. It has to keep this direction open until the second reply, even if it only wants
  to receive.
- A read deadline that the connection given to `Handle` sets itself, for example for each `Read`, applies to the wait
  too. If it is shorter than the time that the peer needs, it ends BIND.
- Data that the client sends during the wait is passed on to the peer. The proxy holds up to 64 KB of it, the rest waits
  in the connection. After such data the proxy does not notice that the client leaves, and the wait ends at the latest
  with `BindTimeout`.

### Finishing in one direction
A client or a server that has finished sending (TCP half-close) still gets everything that the other side sends.
The proxy passes the end of one direction on by the method `CloseWrite() error` of the connection, as `*net.TCPConn`
has it. If a connection given to `Handle`, returned by `Connect` or accepted by the listener of `Listen` hides this
method, for example in a struct that embeds `net.Conn`, the session ends at this moment. Data that is still on the
way in the other direction is lost, and a client that is still sending may lose the end of the answer too. Add
the method to such a wrapper:
```go
func (c wrapper) CloseWrite() error {
	return c.tcp.CloseWrite()
}
```

A server may also answer and close its connection before it has read everything, for example when it refuses an upload.
The client then still gets everything that has arrived from the server, and after it the end of the stream. Closing
the client connection while the client is sending would destroy the end of this answer, so the proxy goes on reading from
the client and drops what the server does not take. The session ends when the client has finished too, at the latest
30 seconds after the connection to the server has failed. So a session may outlive its server
by 30 seconds, unless `IdleTimeout` or the context ends it earlier. Dropped data does not count for `IdleTimeout`.

If the connection to the client fails, the session ends at once.

## Ready-to-use server
[proxyme-server](https://github.com/dblokhin/proxyme-server) is a SOCKS5 server built on this package, also as an image on
[Docker Hub](https://hub.docker.com/r/dblokhin/proxyme). It has its own releases, which may use another version of
the package than the one described here.

## Contributing
We welcome contributions to enhance the functionality and performance of this Socks5 proxy. If you find any bugs or have feature requests, feel free to open an issue or submit a pull request.

Run `make check` before you send a change: it runs everything that the change has to pass, `go vet`, the linter and the tests with the race detector.
It downloads the right version of the linter into `bin/` by itself. The race detector needs cgo and a C compiler.

## License
This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.


## References & useful links
* [RFC 1928: SOCKS Protocol Version 5](http://www.ietf.org/rfc/rfc1928.txt)
* [RFC 1929: Username/Password Authentication for SOCKS V5](http://www.ietf.org/rfc/rfc1929.txt)
* [RFC 1961: GSS-API Authentication Method for SOCKS Version 5](http://www.ietf.org/rfc/rfc1961.txt)

---

We encourage the community to contribute, experiment, and utilize this project for both learning and production purposes. If you are looking for easy-to-use SOCKS5 proxy written in Go, you have come to the right place!

Happy coding!
