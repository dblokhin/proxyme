package proxyme

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

var errUnitWrite = errors.New("write failed")

// sink is a destination that counts how often its sending direction has been ended.
type sink struct {
	data             strings.Builder
	writeErr, endErr error
	ends             int
}

func (s *sink) Write(p []byte) (int, error) {
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	return s.data.Write(p)
}

func (s *sink) CloseWrite() error {
	s.ends++
	return s.endErr
}

// closableSink makes the sink a connection for gssConn.
type closableSink struct {
	*sink
	io.Reader
}

func (closableSink) Close() error { return nil }

func TestRelay_passesDataAndEndOn(t *testing.T) {
	endErr := errors.New("end failed")

	tests := []struct {
		name string
		sink sink
		dst  func(*sink) io.Writer
		err  error
		data string
		ends int
	}{
		{name: "end is passed on", data: "data", ends: 1},
		{name: "end fails", sink: sink{endErr: endErr}, err: endErr, data: "data", ends: 1},
		{name: "write fails", sink: sink{writeErr: errUnitWrite}, err: errUnitWrite},
		{
			name: "no CloseWrite",
			dst:  func(s *sink) io.Writer { return struct{ io.Writer }{s} },
			err:  errors.ErrUnsupported, data: "data",
		},
	}

	for _, tt := range tests {
		for name, idle := range map[string]*limit{"no limit": nil, "limit": newLimit("idle", time.Hour)} {
			t.Run(tt.name+", "+name, func(t *testing.T) {
				s := &sink{writeErr: tt.sink.writeErr, endErr: tt.sink.endErr}
				var dst io.Writer = s
				if tt.dst != nil {
					dst = tt.dst(s)
				}

				if err := relay(dst, strings.NewReader("data"), idle); !errors.Is(err, tt.err) {
					t.Errorf("error %v, want %v", err, tt.err)
				}
				if s.data.String() != tt.data || s.ends != tt.ends {
					t.Errorf("got data %q and %d ends, want %q and %d", s.data.String(), s.ends, tt.data, tt.ends)
				}
			})
		}
	}
}

func TestGSSConn_CloseWriteEndsConnectionBeneath(t *testing.T) {
	s := &sink{}
	if err := closeWrite(&gssConn{raw: closableSink{sink: s}}); err != nil || s.ends != 1 {
		t.Errorf("error %v and %d ends, want none and 1", err, s.ends)
	}

	hidden := &gssConn{raw: struct{ io.ReadWriteCloser }{closableSink{sink: s}}}
	if err := closeWrite(hidden); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("error %v, want %v", err, errors.ErrUnsupported)
	}
}
