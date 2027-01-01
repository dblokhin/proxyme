package proxyme

import (
	"io"
	"net"
	"testing"
	"time"
)

// startProxy runs a SOCKS5 proxy on a local TCP port and returns its address.
func startProxy(t *testing.T, opts Options) string {
	t.Helper()

	socks5, err := New(opts)
	if err != nil {
		t.Fatalf("new: %v", err)
	}

	ls, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })

	go func() {
		for {
			conn, err := ls.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				socks5.Handle(conn, nil)
			}()
		}
	}()

	return ls.Addr().String()
}

// dialThroughProxy connects to target by the CONNECT command without authentication.
func dialThroughProxy(t *testing.T, proxy string, target *net.TCPAddr) *net.TCPConn {
	t.Helper()

	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	exchange := func(request []byte, replySize int) []byte {
		if _, err := conn.Write(request); err != nil {
			t.Fatalf("write to proxy: %v", err)
		}
		reply := make([]byte, replySize)
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatalf("read from proxy: %v", err)
		}
		return reply
	}

	exchange([]byte{protoVersion, 1, uint8(typeNoAuth)}, 2)

	request := []byte{protoVersion, uint8(connect), 0, uint8(ipv4)}
	request = append(request, target.IP.To4()...)
	request = append(request, byte(target.Port>>8), byte(target.Port))
	if reply := exchange(request, 10); reply[1] != uint8(succeeded) {
		t.Fatalf("connect status: %d", reply[1])
	}

	return conn.(*net.TCPConn)
}

// A client may close its connection right after sending. Everything it has sent
// must reach the remote server, even if the server reads slower than the client writes.
func TestConnect_deliversAllDataAfterClientClose(t *testing.T) {
	const total = 16 << 20

	ls, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ls.Close()

	type result struct {
		n   int64
		err error
	}
	received := make(chan result, 1)

	go func() {
		conn, err := ls.Accept()
		if err != nil {
			received <- result{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

		time.Sleep(300 * time.Millisecond) // let the buffers fill up
		n, err := io.Copy(io.Discard, conn)
		received <- result{n, err}
	}()

	proxy := startProxy(t, Options{AllowNoAuth: true})
	client := dialThroughProxy(t, proxy, ls.Addr().(*net.TCPAddr))

	if _, err := client.Write(make([]byte, total)); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("client close: %v", err)
	}

	got := <-received
	if got.err != nil || got.n != total {
		t.Fatalf("remote received %d of %d bytes, err: %v", got.n, total, got.err)
	}
}
