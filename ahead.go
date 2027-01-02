package proxyme

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

// maxAhead is how much is read ahead at most.
const maxAhead = 1 << 16

var errLeft = errors.New("client has left")

// aheadReader is a stream that is being read before anybody can take its data: one Read shows whether the other
// side is still there, and the data of this Read waits for the reader.
type aheadReader struct {
	started chan struct{} // closed when the Read ahead has ended, the fields below are set by then
	stream  io.Reader     // the whole stream, beginning with what has been read ahead
	read    outcome       // of the Read ahead
	empty   bool          // the stream has ended without any data
}

// readAhead starts to read src. If src ends, fails or panics before it has given any data, onLeft is called. A panic
// of onLeft is dropped. Only closing src interrupts the Read.
func readAhead(src io.Reader, onLeft func()) *aheadReader {
	a := &aheadReader{started: make(chan struct{})}
	var data []byte // not in a, which would keep the memory as long as the session lasts

	start(func() error {
		var (
			buf = make([]byte, maxAhead)
			n   int
			err error
		)
		for n == 0 && err == nil { // a Read without data is neither data nor the end
			n, err = src.Read(buf)
		}
		data = buf[:n]
		return err
	}, func(res outcome) {
		rest := src
		if res != (outcome{}) {
			rest = endedReader{res}
		}
		a.stream = io.MultiReader(bytes.NewReader(data), rest)
		a.read, a.empty = res, len(data) == 0
		close(a.started)

		if a.empty {
			onLeft()
		}
	})

	return a
}

// left returns an error if the stream has already ended without any data, or panics if the Read ahead has.
func (a *aheadReader) left() error {
	select {
	case <-a.started:
		if err := a.read.result(); err != nil && a.empty {
			return fmt.Errorf("%w: %w", errLeft, err)
		}
	default:
	}
	return nil
}

func (a *aheadReader) Read(p []byte) (int, error) {
	<-a.started
	return a.stream.Read(p)
}

// WriteTo hands the source itself to io.Copy after the data that has been read ahead. This keeps the zero-copy path
// between TCP connections.
func (a *aheadReader) WriteTo(w io.Writer) (int64, error) {
	<-a.started
	return io.Copy(w, a.stream)
}

// endedReader is a stream whose last Read has ended so. Each further one ends the same way.
type endedReader struct{ last outcome }

func (e endedReader) Read([]byte) (int, error) { return 0, e.last.result() }
