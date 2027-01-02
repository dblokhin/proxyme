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
