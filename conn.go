package proxyme

import (
	"bytes"
	"errors"
	"io"
	"net"
)

// closeWrite ends the sending direction of conn and leaves the other one open.
func closeWrite(conn io.Writer) error {
	if c, ok := conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return errors.ErrUnsupported
}

// copiesItself tells whether io.Copy may leave the copying to dst or to the system.
func copiesItself(dst io.Writer) bool {
	switch dst.(type) {
	case io.ReaderFrom, *net.UnixConn: // the system copies from TCP to *net.UnixConn, although it is no io.ReaderFrom
		return true
	default:
		return false
	}
}

// notingWriter keeps the error of Write. So an error of io.Copy that is not kept here comes from the source.
type notingWriter struct {
	io.Writer
	err error
}

func (w *notingWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, err
}

// gssConn is encapsulated GSSAPI connection. To its reader it is a stream of bytes: the borders of the messages
// do not show.
//
// One goroutine may read and another one write at the same time. The implementation of GSSAPI does not notice this:
// its methods are called one after another.
type gssConn struct {
	raw    io.ReadWriteCloser
	gssapi GSSAPI
	turn   chan struct{} // has room for one: whoever calls a method of gssapi holds the place
	buffer bytes.Buffer  // decoded data that has not been read yet
}

// inTurn runs op, which calls a method of gssapi and copies the result: the next call may overwrite it. Reading from
// and writing to the connection beneath do not belong in op, because one direction would stop the other one.
func (g *gssConn) inTurn(op func() error) error {
	g.turn <- struct{}{}
	defer func() { <-g.turn }()

	return op()
}

func (g *gssConn) Read(p []byte) (int, error) {
	// from raw conn -> gssapi decode -> encapsulated conn -> payload
	for g.buffer.Len() == 0 { // a message may carry no data
		if err := g.receive(); err != nil {
			return 0, err
		}
	}

	return g.buffer.Read(p)
}

// receive takes the next message from the connection beneath and puts its data into the buffer.
func (g *gssConn) receive() error {
	var msg gssapiMessage

	if _, err := msg.ReadFrom(g.raw); err != nil {
		return err
	}
	if err := msg.validate(gssEncapsulation); err != nil {
		return err
	}

	return g.inTurn(func() error {
		payload, err := g.gssapi.Decode(msg.token)
		if err != nil {
			return err
		}

		_, err = g.buffer.Write(payload)

		return err
	})
}

// maxGSSPortion is how much data goes into one message at most. The other half of the largest token is left for what
// Encode adds. The size has to be safe in advance: Encode numbers the messages, so it cannot be asked again to encode
// the same data in smaller portions.
const maxGSSPortion = 1 << 15

// Write returns how many bytes of p have been sent. What the encapsulation adds does not count.
func (g *gssConn) Write(p []byte) (int, error) {
	// payload -> encapsulated conn -> gssapi encode -> raw conn
	sent := 0
	for sent < len(p) {
		portion := p[sent:min(len(p), sent+maxGSSPortion)]
		if err := g.send(portion); err != nil {
			return sent, err
		}
		sent += len(portion)
	}

	return sent, nil
}

// send puts the data into one message and writes it to the connection beneath.
func (g *gssConn) send(data []byte) error {
	var message []byte

	err := g.inTurn(func() error {
		token, err := g.gssapi.Encode(data)
		if err != nil {
			return err
		}

		msg := gssapiMessage{version: subnVersion, messageType: gssEncapsulation, token: token}
		message, err = msg.encode()

		return err
	})
	if err != nil {
		return err
	}

	_, err = writeMessage(g.raw, message)

	return err
}

func (g *gssConn) Close() error {
	return g.raw.Close()
}

// CloseWrite ends the sending direction of the connection beneath: GSSAPI has no message for the end of the stream.
func (g *gssConn) CloseWrite() error {
	return closeWrite(g.raw)
}
