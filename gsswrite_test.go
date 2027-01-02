package proxyme

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// Requirements for writing to a client that has authenticated by GSSAPI: everything that the other side sends reaches
// the client completely and in order, whatever its size is.
//
// What determines the results: RFC 1961, which the README promises, encapsulates the traffic of a TCP relay, and this
// loses nothing. Its section 5 limits the token of a message to 65535 bytes.
//
// Source of all of them: follows from issue #12.

// longerGSSAPI is maskGSSAPI whose Encode puts additional bytes in front of the data, as protection does.
type longerGSSAPI struct {
	maskGSSAPI
	added int
}

func (g longerGSSAPI) Encode(data []byte) ([]byte, error) {
	return append(make([]byte, g.added), mask(data)...), nil
}

// wholeWriter is a connection that hands over everything that it receives until the end in a single Write.
type wholeWriter struct{ net.Conn }

func (c wholeWriter) WriteTo(w io.Writer) (int64, error) {
	data, err := io.ReadAll(c.Conn)
	if err != nil {
		return 0, err
	}
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		err = fmt.Errorf("Write returned %d for %d bytes", n, len(data))
	}
	return int64(n), err
}

// The client decodes the messages one after the other and gets exactly the bytes that the other side has sent, in order,
// and then the end of the stream. This holds after CONNECT and BIND, with and without IdleTimeout, and for any amount
// of data. Afterwards the client can still send, and when it has finished too, onError is not called.
// Reason: without GSSAPI it is the same, and the encapsulation must not show.
//
// It also holds if Encode makes the data longer and if the connection to the other side hands over its data in portions
// of any size: no message is larger than its length field can express.
// Reason: protection always adds something. Real mechanisms add less than 100 bytes to a message, the test up to 1 KB.
func TestGSSWrite_clientGetsEverything(t *testing.T) {
	const largest = 1<<16 - 1 // the largest token

	servers := []connKind{
		endingKinds[0],
		{"all at once", func(c net.Conn) net.Conn { return wholeWriter{c} }},
	}

	forEachRelaying(t, func(t *testing.T, r relaying) {
		for _, server := range servers {
			for _, added := range []int{0, 1, 60, 1 << 10} {
				for _, size := range []int{0, 1, 32 << 10, 32<<10 + 1, largest - added, largest, largest + 1, 200_000, 1 << 20} {
					t.Run(fmt.Sprintf("%s, %d bytes, %d added", server.name, size, added), func(t *testing.T) {
						t.Parallel()
						r := r
						r.server = server.wrap
						r.opts.GSSAPI = func() (GSSAPI, error) { return longerGSSAPI{added: added}, nil }

						s := r.open(t)
						s.greetGSS()
						client := &gssClient{Conn: s.client, added: added}
						s.client = client
						s.server = s.relay(r.command).(*net.TCPConn)

						data, sent := pattern(size), make(chan error, 1)
						go func() { sent <- sendAndEnd(s.server, data) }()
						expectStream(t, client, data)
						if err := <-sent; err != nil {
							t.Errorf("send: %v", err)
						}

						time.Sleep(shortLimit / 4)
						if err := sendAndEnd(client, []byte("late")); err != nil {
							t.Fatalf("send from the client: %v", err)
						}
						expectStream(t, s.server, []byte("late"))
						s.expectNormalEnd()
					})
				}
			}
		}
	})
}
