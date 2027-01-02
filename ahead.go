package proxyme

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

// maxAhead is how much is read ahead at most. It is larger than the payload of any GSSAPI message, so the one Read
// takes a whole message.
const maxAhead = 1 << 16

var errLeft = errors.New("client has left")

// aheadReader is a stream that is being read before anybody can take its data: one Read shows whether the other
// side is still there, and the data of this Read waits for the reader.
type aheadReader struct {
	started chan struct{} // closed when the Read ahead has ended, the fields below are set by then
	stream  io.Reader     // the whole stream, beginning with what has been read ahead
	end     error         // why the stream has ended without any data, nil if there is data
}

// readAhead starts to read src. If src ends or fails before it has given any data, onLeft is called.
// Only closing src interrupts the Read.
func readAhead(src io.Reader, onLeft func()) *aheadReader {
	a := &aheadReader{started: make(chan struct{})}

	go func() {
		var (
			data = make([]byte, maxAhead)
			n    int
			err  error
		)
		for n == 0 && err == nil { // an empty GSSAPI message is neither data nor the end
			n, err = src.Read(data)
		}

		rest := src
		if err != nil {
			rest = endedReader{err}
		}
		a.stream = io.MultiReader(bytes.NewReader(data[:n]), rest)
		if n == 0 {
			a.end = err
		}
		close(a.started)

		if a.end != nil {
			onLeft()
		}
	}()

	return a
}

// left returns an error if the stream has already ended without any data.
func (a *aheadReader) left() error {
	select {
	case <-a.started:
		if a.end != nil {
			return fmt.Errorf("%w: %w", errLeft, a.end)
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

// endedReader is a stream that has ended with err.
type endedReader struct{ err error }

func (e endedReader) Read([]byte) (int, error) { return 0, e.err }
