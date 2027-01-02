package proxyme

import (
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestRelay_tellsWhichSideHasFailed(t *testing.T) {
	t.Parallel()

	type args struct {
		src   io.Reader
		limit time.Duration
	}
	type mockSet struct {
		dst io.Writer
	}
	writes := func(n int, err error) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			dst := NewMockTCPConn(gomock.NewController(t))
			dst.EXPECT().Write([]byte("data")).Return(n, err)
			return mockSet{dst}
		}
	}
	// copies is a destination that copies by itself. Its error does not tell the side, an empty Write does.
	copies := func(err error, emptyWrite ...error) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			dst := NewMockDirectDestination(gomock.NewController(t))
			dst.EXPECT().ReadFrom(gomock.Any()).Return(int64(0), err)
			for _, res := range emptyWrite {
				dst.EXPECT().Write(gomock.Len(0)).Return(0, res)
			}
			return mockSet{dst}
		}
	}
	data := func() io.Reader { return struct{ io.Reader }{strings.NewReader("data")} } // no io.WriterTo
	failing := func() io.Reader { return io.MultiReader(data(), iotest.ErrReader(errUnitRead)) }

	tests := map[string]struct {
		args                args
		setupMocks          func(t *testing.T) mockSet
		wantRead, wantWrite error
	}{
		"end":                          {args{data(), 0}, writes(4, nil), nil, nil},
		"end, limit":                   {args{data(), time.Hour}, writes(4, nil), nil, nil},
		"source fails":                 {args{failing(), 0}, writes(4, nil), errUnitRead, nil},
		"source fails, limit":          {args{failing(), time.Hour}, writes(4, nil), errUnitRead, nil},
		"destination fails":            {args{failing(), 0}, writes(0, errUnitWrite), nil, errUnitWrite},
		"destination fails, limit":     {args{failing(), time.Hour}, writes(0, errUnitWrite), nil, errUnitWrite},
		"destination takes a part":     {args{data(), 0}, writes(1, nil), nil, io.ErrShortWrite},
		"copies itself, end":           {args{data(), 0}, copies(nil), nil, nil},
		"copies itself, source fails":  {args{data(), 0}, copies(errUnitRead, nil), errUnitRead, nil},
		"copies itself, refuses write": {args{data(), 0}, copies(errUnitWrite, net.ErrClosed), nil, errUnitWrite},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)

			readErr, writeErr := relay(ms.dst, tt.args.src, newLimit("idle", tt.args.limit))
			require.ErrorIs(t, readErr, tt.wantRead)
			require.ErrorIs(t, writeErr, tt.wantWrite)
		})
	}
}

// The errors of TCP connections that copy by themselves have to be told apart as well. No clock is needed: every
// connection has already failed or ended.
func TestRelay_tellsWhichTCPConnectionHasFailed(t *testing.T) {
	t.Parallel()
	past := time.Unix(1, 0)

	type args struct {
		breaks func(t *testing.T, src, dst, sender, receiver *net.TCPConn)
	}
	reads := func(t *testing.T, readErr, writeErr error) {
		require.Error(t, readErr)
		require.NoError(t, writeErr)
	}
	writes := func(t *testing.T, readErr, writeErr error) {
		require.NoError(t, readErr)
		require.Error(t, writeErr)
	}

	tests := map[string]struct {
		args  args
		check func(t *testing.T, readErr, writeErr error)
	}{
		"source is reset": {args{func(t *testing.T, _, _, sender, _ *net.TCPConn) {
			require.NoError(t, sender.SetLinger(0))
			require.NoError(t, sender.Close())
		}}, reads},
		"source is late": {args{func(t *testing.T, src, _, _, _ *net.TCPConn) {
			require.NoError(t, src.SetReadDeadline(past))
		}}, reads},
		"destination is reset": {args{func(t *testing.T, _, dst, sender, receiver *net.TCPConn) {
			require.NoError(t, receiver.SetLinger(0))
			require.NoError(t, receiver.Close())
			_, err := dst.Read(make([]byte, 1)) // returns when the reset has arrived
			require.Error(t, err)
			_, err = sender.Write([]byte("data"))
			require.NoError(t, err)
		}}, writes},
		"destination is late": {args{func(t *testing.T, _, dst, sender, _ *net.TCPConn) {
			require.NoError(t, dst.SetWriteDeadline(past))
			_, err := sender.Write([]byte("data"))
			require.NoError(t, err)
		}}, writes},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			src, sender := tcpPair(t)
			dst, receiver := tcpPair(t)
			tt.args.breaks(t, src, dst, sender, receiver)

			readErr, writeErr := relay(dst, src, nil)
			tt.check(t, readErr, writeErr)
		})
	}
}

// tcpPair returns both ends of a connection on the local computer.
func tcpPair(t *testing.T) (ours, theirs *net.TCPConn) {
	t.Helper()
	ls, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer ls.Close()

	theirs, err = net.DialTCP("tcp4", nil, ls.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	t.Cleanup(func() { _ = theirs.Close() })
	ours, err = ls.AcceptTCP()
	require.NoError(t, err)
	t.Cleanup(func() { _ = ours.Close() })
	return ours, theirs
}

func Test_upload(t *testing.T) {
	t.Parallel()

	type args struct {
		pieces []string // what the client sends, each piece comes with a Read of its own
		end    error    // what comes after them
	}
	type mockSet struct {
		remote io.Writer
	}
	errEnd := errors.New("end failed")
	// takes is a server that gets only the first piece.
	takes := func(writeErr error, closeWrite ...error) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			remote := NewMockTCPConn(gomock.NewController(t))
			write := remote.EXPECT().Write([]byte("data")).Return(len("data"), writeErr)
			for _, res := range closeWrite {
				remote.EXPECT().CloseWrite().Return(res).After(write)
			}
			return mockSet{remote}
		}
	}
	one, several := []string{"data"}, []string{"data", "to be", "dropped"}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T) mockSet
		wantErr    error
		wantFailed []error // the reported failures of the server
	}{
		"end is passed on":          {args{one, io.EOF}, takes(nil, nil), nil, nil},
		"client fails":              {args{one, errUnitRead}, takes(nil), errUnitRead, nil},
		"server fails":              {args{several, io.EOF}, takes(errUnitWrite), nil, []error{errUnitWrite}},
		"server fails, then client": {args{several, errUnitRead}, takes(errUnitWrite), errUnitRead, []error{errUnitWrite}},
		"end fails":                 {args{one, io.EOF}, takes(nil, errEnd), errEndNotPassed, nil},
		"end finds a broken connection": {
			args{one, io.EOF}, takes(nil, &net.OpError{Err: syscall.ENOTCONN}), nil, []error{syscall.ENOTCONN},
		},
		"no CloseWrite": {args{one, io.EOF}, func(t *testing.T) mockSet {
			return mockSet{struct{ io.Writer }{takes(nil)(t).remote}}
		}, errEndNotPassed, nil},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)
			var pieces []io.Reader
			for _, piece := range tt.args.pieces {
				pieces = append(pieces, strings.NewReader(piece))
			}
			client := io.MultiReader(append(pieces, endedReader{outcome{err: tt.args.end}})...)
			var failed []error
			serverFailed := func(err error) { failed = append(failed, err) }

			require.ErrorIs(t, upload(ms.remote, client, nil, serverFailed), tt.wantErr)
			require.Len(t, failed, len(tt.wantFailed))
			for i, want := range tt.wantFailed {
				require.ErrorIs(t, failed[i], want)
			}
			for _, piece := range pieces {
				require.Zero(t, piece.(*strings.Reader).Len(), "the client has not been read to the end")
			}
		})
	}
}

func Test_download(t *testing.T) {
	t.Parallel()

	type args struct {
		end error // what the server gives after its data
	}
	type mockSet struct {
		client io.Writer
	}
	errEnd := errors.New("end failed")
	takes := func(writeErr error, closeWrite ...error) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			client := NewMockTCPConn(gomock.NewController(t))
			write := client.EXPECT().Write([]byte("data")).Return(len("data"), writeErr)
			for _, res := range closeWrite {
				client.EXPECT().CloseWrite().Return(res).After(write)
			}
			return mockSet{client}
		}
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T) mockSet
		wantErr    error
		wantFailed []error
	}{
		"end is passed on":                   {args{io.EOF}, takes(nil, nil), nil, nil},
		"end fails":                          {args{io.EOF}, takes(nil, errEnd), errEndNotPassed, nil},
		"client fails":                       {args{io.EOF}, takes(errUnitWrite), errUnitWrite, nil},
		"failure of the server is an end":    {args{errUnitRead}, takes(nil, nil), nil, []error{errUnitRead}},
		"server fails, end cannot be passed": {args{errUnitRead}, takes(nil, errEnd), errEndNotPassed, []error{errUnitRead}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t)
			remote := io.MultiReader(strings.NewReader("data"), endedReader{outcome{err: tt.args.end}})
			var failed []error
			serverFailed := func(err error) { failed = append(failed, err) }

			require.ErrorIs(t, download(ms.client, remote, nil, serverFailed), tt.wantErr)
			require.Equal(t, tt.wantFailed, failed)
		})
	}
}

// Only a failure of the client that is more than its leaving is an error of the session.
func Test_link_tellsFailureFromOrdinaryEnd(t *testing.T) {
	t.Parallel()

	type args struct {
		end error // what the client connection gives after its data
	}
	type mockSet struct {
		client, remote *MockTCPConn
		closed         chan struct{} // ends the Read of the silent server
	}
	setupMocks := func(closeWrite ...error) func(t *testing.T) mockSet {
		return func(t *testing.T) mockSet {
			ctrl := gomock.NewController(t)
			ms := mockSet{NewMockTCPConn(ctrl), NewMockTCPConn(ctrl), make(chan struct{})}
			ms.remote.EXPECT().Read(gomock.Any()).DoAndReturn(func([]byte) (int, error) {
				<-ms.closed
				return 0, net.ErrClosed
			})
			ms.client.EXPECT().CloseWrite().Return(nil)
			for _, res := range closeWrite {
				ms.remote.EXPECT().CloseWrite().Return(res)
			}
			return ms
		}
	}
	system := func(err error) error { return &net.OpError{Op: "read", Err: err} }

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T) mockSet
		want       error
	}{
		"failure":                 {args{errUnitRead}, setupMocks(), errUnitRead},
		"deadline":                {args{system(os.ErrDeadlineExceeded)}, setupMocks(), os.ErrDeadlineExceeded},
		"cut off":                 {args{io.ErrUnexpectedEOF}, setupMocks(), nil},
		"closed pipe":             {args{io.ErrClosedPipe}, setupMocks(), nil},
		"closed":                  {args{system(net.ErrClosed)}, setupMocks(), nil},
		"reset":                   {args{system(syscall.ECONNRESET)}, setupMocks(), nil},
		"aborted":                 {args{system(syscall.ECONNABORTED)}, setupMocks(), nil},
		"broken pipe":             {args{system(syscall.EPIPE)}, setupMocks(), nil},
		"not connected":           {args{system(syscall.ENOTCONN)}, setupMocks(), nil},
		"given up by the system":  {args{system(syscall.ETIMEDOUT)}, setupMocks(), nil},
		"end cannot be passed on": {args{io.EOF}, setupMocks(errUnitWrite), nil},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := tt.setupMocks(t)

				err := link(&state{conn: ms.client, stream: endedReader{outcome{err: tt.args.end}}}, ms.remote)
				require.ErrorIs(t, err, tt.want)

				close(ms.closed)
				synctest.Wait() // the direction that link has left behind ends
			})
		})
	}
}

// The first failure counts: that the server also refuses the next data of the client neither extends the limit nor
// replaces the error.
func Test_link_firstFailureCounts(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const pause = afterFailure / 3
		ctrl := gomock.NewController(t)
		client, remote := NewMockTCPConn(ctrl), NewMockTCPConn(ctrl)
		stream, sender := io.Pipe()
		defer sender.Close()

		remote.EXPECT().Read(gomock.Any()).Return(0, errUnitRead)
		client.EXPECT().CloseWrite().Return(nil)
		remote.EXPECT().Write([]byte("data")).Return(0, errUnitWrite)
		go func() {
			time.Sleep(pause)
			_, _ = sender.Write([]byte("data"))
		}()

		start := time.Now() // of the fake clock
		require.ErrorIs(t, link(&state{conn: client, stream: stream}, remote), errUnitRead)
		require.Equal(t, afterFailure, time.Since(start))
	})
}

// A panic counts more than the failure before it and does not wait for the other direction.
func Test_link_panicAfterFailure(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const pause = afterFailure / 3
		ctrl := gomock.NewController(t)
		client, remote := NewMockTCPConn(ctrl), NewMockTCPConn(ctrl)
		stream := NewMockConn(ctrl)

		remote.EXPECT().Read(gomock.Any()).Return(0, errUnitRead)
		client.EXPECT().CloseWrite().Return(nil)
		stream.EXPECT().Read(gomock.Any()).DoAndReturn(func([]byte) (int, error) {
			time.Sleep(pause)
			panic("read")
		})

		start := time.Now() // of the fake clock
		require.PanicsWithValue(t, "read", func() { _ = link(&state{conn: client, stream: stream}, remote) })
		require.Equal(t, pause, time.Since(start))
	})
}

func TestGSSConn_CloseWriteEndsConnectionBeneath(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)

	raw := NewMockTCPConn(ctrl)
	raw.EXPECT().CloseWrite().Return(nil)
	require.NoError(t, closeWrite(&gssConn{raw: raw}))

	require.ErrorIs(t, closeWrite(&gssConn{raw: NewMockConn(ctrl)}), errors.ErrUnsupported)
}
