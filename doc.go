// Package proxyme implements the server side of the SOCKS5 protocol (RFC 1928) for connections that the program
// accepts itself: [New] creates a handler from [Options], and [SOCKS5.Handle] carries the session of one client and
// closes its connection.
//
// Supported are the commands CONNECT and BIND, the latter only with Options.Listen, and destinations given as
// an IPv4 address, an IPv6 address or a domain name. UDP ASSOCIATE is not supported, the client gets the reply
// X'07' (command not supported).
//
// A client authenticates by username and password (RFC 1929), by GSSAPI (RFC 1961) or not at all. Options enables
// these methods, at least one is required. For GSSAPI the package handles the messages of RFC 1961, while
// the program provides the security mechanism and the protection of the data, see [GSSAPI].
//
// Options.Connect and Options.Listen replace the way the connections to the other side are made. Every phase of
// a session has a time limit by default, see [Options].
//
// The functions of Options do not get the client as an argument. For rules that depend on the client call New for each
// connection, then the functions can share what they know about it. The example RulesForEachClient does so.
package proxyme
