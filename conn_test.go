package proxyme

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
)

// overheadGSSAPI adds a 16-byte header to every encoded token so tests catch missing overhead headroom.
type overheadGSSAPI struct {
	maskGSSAPI
	failAfter int
	calls     int
	encodeErr error
}

func (g *overheadGSSAPI) Encode(data []byte) ([]byte, error) {
	g.calls++
	if g.encodeErr != nil && g.calls > g.failAfter {
		return nil, g.encodeErr
	}
	out := make([]byte, 16+len(data))
	copy(out[:16], "gssapi-wrap-hdr:")
	copy(out[16:], mask(data))
	return out, nil
}

func (g *overheadGSSAPI) Decode(token []byte) ([]byte, error) {
	if len(token) < 16 {
		return nil, errors.New("short token")
	}
	return mask(token[16:]), nil
}

type failingWriteConn struct {
	bytes.Buffer
	failAfter int
	writes    int
	writeErr  error
}

func (c *failingWriteConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *failingWriteConn) Close() error             { return nil }

func (c *failingWriteConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writeErr != nil && c.writes > c.failAfter {
		return 0, c.writeErr
	}
	return c.Buffer.Write(p)
}

func decodeGSSStream(t *testing.T, r io.Reader, g GSSAPI) []byte {
	t.Helper()
	var out []byte
	for {
		var msg gssapiMessage
		_, err := msg.ReadFrom(r)
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("read GSSAPI message: %v", err)
		}
		if err := msg.validate(gssEncapsulation); err != nil {
			t.Fatalf("validate GSSAPI message: %v", err)
		}
		chunk, err := g.Decode(msg.token)
		if err != nil {
			t.Fatalf("decode GSSAPI token: %v", err)
		}
		out = append(out, chunk...)
	}
}

func decodeGSSBytes(t *testing.T, r io.Reader, g GSSAPI, size int) []byte {
	t.Helper()
	var out []byte
	for len(out) < size {
		var msg gssapiMessage
		if _, err := msg.ReadFrom(r); err != nil {
			t.Fatalf("read GSSAPI message: %v", err)
		}
		if err := msg.validate(gssEncapsulation); err != nil {
			t.Fatalf("validate GSSAPI message: %v", err)
		}
		chunk, err := g.Decode(msg.token)
		if err != nil {
			t.Fatalf("decode GSSAPI token: %v", err)
		}
		out = append(out, chunk...)
	}
	return out
}

func TestGSSConn_Write_returnsPayloadLengthAndSplitsChunks(t *testing.T) {
	t.Run("single Write larger than max token with Encode overhead", func(t *testing.T) {
		gss := &overheadGSSAPI{}
		var wire bytes.Buffer
		conn := gssConn{
			raw:    &failingWriteConn{Buffer: wire},
			gssapi: gss,
		}

		want := pattern(100 << 10)
		n, err := conn.Write(want)
		if err != nil {
			t.Fatalf("Write() error = %v", err)
		}
		if n != len(want) {
			t.Fatalf("Write() = %d, want %d", n, len(want))
		}

		got := decodeGSSStream(t, &conn.raw.(*failingWriteConn).Buffer, gss)
		if !bytes.Equal(got, want) {
			t.Fatalf("decoded %d bytes that differ from %d sent bytes", len(got), len(want))
		}
	})

	t.Run("io.Copy relays multiple chunks", func(t *testing.T) {
		gss := &overheadGSSAPI{}
		raw := &failingWriteConn{}
		conn := gssConn{raw: raw, gssapi: gss}

		want := pattern(256 << 10)
		n, err := io.Copy(conn, bytes.NewReader(want))
		if err != nil {
			t.Fatalf("io.Copy() error = %v", err)
		}
		if n != int64(len(want)) {
			t.Fatalf("io.Copy() = %d, want %d", n, len(want))
		}

		got := decodeGSSStream(t, &raw.Buffer, gss)
		if !bytes.Equal(got, want) {
			t.Fatalf("decoded %d bytes that differ from %d sent bytes", len(got), len(want))
		}
	})

	t.Run("returns already written payload length on error", func(t *testing.T) {
		writeErr := errors.New("write failed")
		conn := gssConn{
			raw:    &failingWriteConn{failAfter: 1, writeErr: writeErr},
			gssapi: &overheadGSSAPI{},
		}

		payload := pattern(64 << 10)
		n, err := conn.Write(payload)
		if !errors.Is(err, writeErr) {
			t.Fatalf("Write() error = %v, want %v", err, writeErr)
		}
		if n != 32<<10 {
			t.Fatalf("Write() = %d, want %d", n, 32<<10)
		}
	})

	t.Run("returns already written payload length on Encode error", func(t *testing.T) {
		encodeErr := errors.New("encode failed")
		conn := gssConn{
			raw:    &failingWriteConn{},
			gssapi: &overheadGSSAPI{failAfter: 1, encodeErr: encodeErr},
		}

		payload := pattern(64 << 10)
		n, err := conn.Write(payload)
		if !errors.Is(err, encodeErr) {
			t.Fatalf("Write() error = %v, want %v", err, encodeErr)
		}
		if n != 32<<10 {
			t.Fatalf("Write() = %d, want %d", n, 32<<10)
		}
	})
}

func TestGSSAPI_relaysMultiChunkAnswerOverTCP(t *testing.T) {
	clientGSS := &overheadGSSAPI{}
	r := relaying{}
	r.opts.GSSAPI = func() (GSSAPI, error) { return &overheadGSSAPI{}, nil }

	s := r.open(t)
	s.send(protoVersion, 1, uint8(typeGSSAPI))
	if got := s.receive(2); !bytes.Equal(got, []byte{protoVersion, uint8(typeGSSAPI)}) {
		t.Fatalf("reply to greeting: %v", got)
	}
	s.send(gssMessage(gssAuthentication, []byte("token"))...)
	s.receiveGSS(gssAuthentication, 1)

	encodedLevel, err := clientGSS.Encode([]byte{1})
	if err != nil {
		t.Fatalf("encode protection level: %v", err)
	}
	s.send(gssMessage(gssProtection, encodedLevel)...)
	var replyMsg gssapiMessage
	if _, err := replyMsg.ReadFrom(s.client); err != nil {
		t.Fatalf("read protection reply: %v", err)
	}

	ls := listenLocal(t)
	cmd := commandTo(connect, ls.Addr().(*net.TCPAddr))
	for _, field := range [][]byte{cmd[:1], cmd[1:2], cmd[2:3], cmd[3:4], cmd[4:8], cmd[8:]} {
		encodedField, err := clientGSS.Encode(field)
		if err != nil {
			t.Fatalf("encode command field: %v", err)
		}
		s.send(gssMessage(gssEncapsulation, encodedField)...)
	}

	if reply := decodeGSSBytes(t, s.client, clientGSS, 10); reply[1] != uint8(succeeded) {
		t.Fatalf("command reply = %v, want succeeded", reply)
	}
	s.server = accept(t, ls).(*net.TCPConn)

	answer := pattern(256 << 10)
	sent := make(chan error, 1)
	go func() { sent <- sendAndEnd(s.server, answer) }()

	if err := s.client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}

	got := decodeGSSStream(t, s.client, clientGSS)
	if !bytes.Equal(got, answer) {
		t.Fatalf("client got %d bytes that differ from %d sent bytes", len(got), len(answer))
	}
	if err := <-sent; err != nil {
		t.Errorf("send answer: %v", err)
	}
	s.expectNormalEnd()
}
