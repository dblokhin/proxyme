package proxyme

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

// reusingGSSAPI decodes every token into the same memory.
type reusingGSSAPI struct {
	maskGSSAPI
	memory [16]byte
}

func (g *reusingGSSAPI) Decode(token []byte) ([]byte, error) {
	return g.memory[:copy(g.memory[:], mask(token))], nil
}

func (g *reusingGSSAPI) Encode(data []byte) ([]byte, error) { return g.Decode(data) }

// encapsulated is a connection that brings the parts as GSSAPI messages and then what follows.
func encapsulated(then io.Reader, parts ...string) *gssConn {
	var raw bytes.Buffer
	for _, part := range parts {
		raw.Write(gssMessage(gssEncapsulation, mask([]byte(part))))
	}
	return &gssConn{raw: closableSink{&sink{}, io.MultiReader(&raw, then)}, gssapi: &reusingGSSAPI{}}
}

func TestGSSConn_readsStream(t *testing.T) {
	conn := encapsulated(&bytes.Buffer{}, "", "first", "", "", "the second", "3", "")
	if err := iotest.TestReader(conn, []byte("firstthe second3")); err != nil {
		t.Error(err)
	}
}

func TestGSSConn_failsAfterDataBefore(t *testing.T) {
	got, err := io.ReadAll(iotest.OneByteReader(encapsulated(iotest.ErrReader(errUnitRead), "before")))
	if string(got) != "before" || !errors.Is(err, errUnitRead) {
		t.Errorf("got %q, %v, want %q, %v", got, err, "before", errUnitRead)
	}
}

func TestGSSConn_writeKeepsUnreadData(t *testing.T) {
	conn := encapsulated(&bytes.Buffer{}, "command, data")
	command := make([]byte, len("command"))
	if _, err := io.ReadFull(conn, command); err != nil {
		t.Fatalf("read: %v", err)
	}
	if _, err := conn.Write([]byte("reply, longer")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got, err := io.ReadAll(conn); string(got) != ", data" || err != nil {
		t.Errorf("got %q, %v, want %q", got, err, ", data")
	}
}

func TestGSSConn_writeCountsSentData(t *testing.T) {
	tests := []struct {
		name     string
		token    int // the size of every token
		messages int // how many the connection beneath takes
		sent     int
		err      error
	}{
		{"everything", gssMaxTokenSize, 3, 2*maxGSSPortion + 1, nil},
		{"connection fails at the first message", gssMaxTokenSize, 0, 0, errUnitWrite},
		{"connection fails at the last message", gssMaxTokenSize, 2, 2 * maxGSSPortion, errUnitWrite},
		{"token too large", gssMaxTokenSize + 1, 3, 0, errInvalidTokenSize},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := &failingAfter{left: tt.messages}
			conn := &gssConn{raw: raw, gssapi: sizedGSSAPI{size: tt.token}}
			n, err := conn.Write(make([]byte, 2*maxGSSPortion+1))
			if n != tt.sent || !errors.Is(err, tt.err) {
				t.Errorf("got %d, %v, want %d, %v", n, err, tt.sent, tt.err)
			}
		})
	}
}

// sizedGSSAPI encodes any data into a token of the given size.
type sizedGSSAPI struct {
	maskGSSAPI
	size int
}

func (g sizedGSSAPI) Encode([]byte) ([]byte, error) { return make([]byte, g.size), nil }

// failingAfter is a connection whose Write fails after some successful calls.
type failingAfter struct {
	io.ReadWriteCloser
	left int
}

func (c *failingAfter) Write(p []byte) (int, error) {
	if c.left == 0 {
		return 0, errUnitWrite
	}
	c.left--
	return len(p), nil
}
