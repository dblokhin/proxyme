# Proxyme SOCKS5 server

[![Go Report Card](https://goreportcard.com/badge/github.com/dblokhin/proxyme)](https://goreportcard.com/report/github.com/dblokhin/proxyme)
[![GoDoc](https://godoc.org/github.com/dblokhin/proxyme?status.svg)](https://godoc.org/github.com/dblokhin/proxyme)

This is an efficient and lightweight implementation of a SOCKS5 Proxy written in pure Go (Golang) without any
dependencies, only its own tests have some. The proxy supports key features like CONNECT, BIND, and AUTH (both with
and without username/password authentication, and GSSAPI SOCKS5 authentication flow).

## Project Status
This project is currently **active** and maintained. We aim to continually improve its performance and feature set. 
Feedback and contributions are greatly appreciated!

## Features
This project fully implements all the requirements outlined in the specifications of RFC 1928, RFC 1929, and RFC 1961,
with the exception of the UDP ASSOCIATE command, which may be implemented in the future.

- **CONNECT command**: Standard command for connecting to a destination server.
- **Custom CONNECT**: Allows creating customs tunnels to destination server. The connection may have any local address:
  if it is not a TCP address with a valid IP, the client gets `0.0.0.0:0` in the successful reply.
- **BIND command**: Allows an incoming connection from the host that the client has named in its request.
  The IP address of the peer is compared, its port is not, so the request may also name port 0. Connections from other
  addresses are closed while BIND goes on waiting. The address `0.0.0.0` or `::` turns the check off for this request.
  A domain name is resolved by the proxy itself with the resolver of the system, also if `Connect` is specified.
- **Replies to refused commands**: a client whose command cannot be carried out, for example because of an unknown
  address type, gets a reply with the reason. The documentation of `Handle` lists the reasons and their order.
- **AUTH support**:
    - No authentication (anonymous access);
    - Username/Password authentication (rfc1929);
    - GSSAPI SOCKS5 protocol flow (rfc1961);
    - Several methods can be enabled together, see
      [Choice of the authentication method](#choice-of-the-authentication-method).
- Custom BIND command (bind callback).
- **Time limits**: handshake, connect, BIND and idle sessions are limited by default.
- **Context support**: a session can be stopped at any moment.
- **Half-close**: one side can finish sending and still receive the rest of the answer.

## Getting Started
### Golang package usage
```go
func main() {
	opts := Options{
		AllowNoAuth: true,
	}

	socks5, _ := New(opts)
	ls, _ := net.Listen("tcp", ":1080")
	
	for {
		conn, _ := ls.Accept()   	// accept new client connection
		socks5.Handle(conn, nil) 	// run socks5 over client connection
	}
}
```

### Choice of the authentication method
`GSSAPI`, `Authenticate` and `AllowNoAuth` of `Options` enable the methods. If a client offers several enabled methods,
the server uses the first of them in this order, whatever the order of the client is:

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

### Time limits and stopping
Every phase of a session is limited. Zero means the default value, a negative value turns the limit off.

| `Options` field    | Limits                                                                     | Default    |
|--------------------|----------------------------------------------------------------------------|------------|
| `HandshakeTimeout` | greeting, authentication and command together; accepting each reply to it  | 30 seconds |
| `ConnectTimeout`   | connecting to the remote server, unless `Connect` is specified             | 30 seconds |
| `BindTimeout`      | waiting for the expected peer of BIND; before that, resolving its name     | 2 minutes  |
| `IdleTimeout`      | relaying while no data passes in either direction                          | 1 hour     |

An expired limit is reported to `onError` by an error that matches `os.ErrDeadlineExceeded`.

`HandleContext` works as `Handle` and also closes the connections of the session and returns when its context ends:
```go
socks5.HandleContext(ctx, conn, onError)
```

### The address that BIND reports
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

### Waiting for the peer of BIND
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

A client or a server that is just gone, for example after a reset of the connection, is an ordinary end and is not
reported. Any other failure has cut the session off, for example a deadline that a connection sets itself or a GSSAPI
message that cannot be decoded. `onError` gets the first such failure, on whatever side, when the session has ended.
If the context or `IdleTimeout` ends the session before, `onError` gets only their error.

### Closing the client connection
The connection belongs to `Handle`: when `Handle` or `HandleContext` returns, it is closed, whatever has ended
the session. A client that is refused gets its reply before. Closing the connection once more after the return does
no harm.

### Binary Usage: SOCKS5 server proxyme
Check [this](https://github.com/dblokhin/proxyme-server) out to use socks5 server. You can pull the ready-to-use image from [Docker Hub](https://hub.docker.com/r/dblokhin/proxyme).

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
