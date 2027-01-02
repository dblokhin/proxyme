package proxyme

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"
	"testing/synctest"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// gssMocks are the connection beneath a gssConn and the implementation of GSSAPI that it uses.
type gssMocks struct {
	raw    *MockConn
	gssapi *MockGSSAPI
	memory []byte // what gssapi returns is always in the same memory, as the interface allows
}

func newGSSMocks(t *testing.T) *gssMocks {
	t.Helper()
	ctrl := gomock.NewController(t)
	return &gssMocks{raw: NewMockConn(ctrl), gssapi: NewMockGSSAPI(ctrl), memory: make([]byte, 16)}
}

// expectParts makes the connection bring the parts as GSSAPI messages and then what follows.
func (m *gssMocks) expectParts(then io.Reader, parts ...string) {
	var messages bytes.Buffer
	decoded := make([]any, len(parts))
	for i, part := range parts {
		token := mask([]byte(part))
		messages.Write(gssMessage(gssEncapsulation, token))
		decoded[i] = m.gssapi.EXPECT().Decode(token).
			DoAndReturn(func([]byte) ([]byte, error) { return m.memory[:copy(m.memory, part)], nil })
	}
	gomock.InOrder(decoded...)
	m.raw.EXPECT().Read(gomock.Any()).DoAndReturn(io.MultiReader(&messages, then).Read).MinTimes(1)
}

func TestGSSConn_readsStream(t *testing.T) {
	t.Parallel()
	ms := newGSSMocks(t)
	ms.expectParts(&bytes.Buffer{}, "", "first", "", "", "the second", "3", "")

	require.NoError(t, iotest.TestReader(&gssConn{raw: ms.raw, gssapi: ms.gssapi, turn: make(chan struct{}, 1)}, []byte("firstthe second3")))
}

func TestGSSConn_failsAfterDataBefore(t *testing.T) {
	t.Parallel()
	ms := newGSSMocks(t)
	ms.expectParts(iotest.ErrReader(errUnitRead), "before")

	got, err := io.ReadAll(iotest.OneByteReader(&gssConn{raw: ms.raw, gssapi: ms.gssapi, turn: make(chan struct{}, 1)}))
	require.Equal(t, "before", string(got))
	require.ErrorIs(t, err, errUnitRead)
}

func TestGSSConn_writeKeepsUnreadData(t *testing.T) {
	t.Parallel()
	const reply = "reply, longer"
	ms := newGSSMocks(t)
	ms.expectParts(&bytes.Buffer{}, "command, data")
	ms.gssapi.EXPECT().Encode([]byte(reply)).DoAndReturn(func([]byte) ([]byte, error) {
		return ms.memory[:copy(ms.memory, mask([]byte(reply)))], nil // over what Decode has returned
	})
	message := gssMessage(gssEncapsulation, mask([]byte(reply)))
	ms.raw.EXPECT().Write(message).Return(len(message), nil)
	conn := &gssConn{raw: ms.raw, gssapi: ms.gssapi, turn: make(chan struct{}, 1)}

	command := make([]byte, len("command"))
	_, err := io.ReadFull(conn, command)
	require.NoError(t, err)
	require.Equal(t, "command", string(command))

	_, err = conn.Write([]byte(reply))
	require.NoError(t, err)

	got, err := io.ReadAll(conn)
	require.NoError(t, err)
	require.Equal(t, ", data", string(got))
}

// However a call of Decode ends, Encode is called only after it, and then it is called.
func TestGSSConn_methodsTakeTurns(t *testing.T) {
	t.Parallel()
	token := mask([]byte("data"))

	tests := map[string]struct {
		decode func() ([]byte, error)
		check  func(t *testing.T, gotErr error, panicked any)
	}{
		"success": {
			decode: func() ([]byte, error) { return []byte("data"), nil },
			check: func(t *testing.T, gotErr error, panicked any) {
				require.NoError(t, gotErr)
				require.Nil(t, panicked)
			},
		},
		"error": {
			decode: func() ([]byte, error) { return nil, errUnitRead },
			check: func(t *testing.T, gotErr error, panicked any) {
				require.ErrorIs(t, gotErr, errUnitRead)
				require.Nil(t, panicked)
			},
		},
		"panic": {
			decode: func() ([]byte, error) { panic(errUnitRead) },
			check: func(t *testing.T, _ error, panicked any) {
				require.Equal(t, errUnitRead, panicked)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ms := newGSSMocks(t)
				release, encoding := make(chan struct{}), make(chan struct{})
				ms.raw.EXPECT().Read(gomock.Any()).MinTimes(1).
					DoAndReturn(bytes.NewReader(gssMessage(gssEncapsulation, token)).Read)
				ms.raw.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) { return len(p), nil })
				// gomock calls these functions without its lock, so they may wait for each other
				ms.gssapi.EXPECT().Decode(token).DoAndReturn(func([]byte) ([]byte, error) {
					<-release
					return tt.decode()
				})
				ms.gssapi.EXPECT().Encode([]byte("reply")).DoAndReturn(func(data []byte) ([]byte, error) {
					close(encoding)
					return mask(data), nil
				})
				conn := &gssConn{raw: ms.raw, gssapi: ms.gssapi, turn: make(chan struct{}, 1)}

				read, written := make(chan struct{}), make(chan error, 1)
				var (
					gotErr   error
					panicked any
				)
				go func() {
					defer close(read)
					defer func() { panicked = recover() }()
					_, gotErr = conn.Read(make([]byte, 1))
				}()
				synctest.Wait()
				go func() {
					_, err := conn.Write([]byte("reply"))
					written <- err
				}()
				synctest.Wait()
				select {
				case <-encoding:
					require.Fail(t, "Encode is called while Decode is running")
				default:
				}

				close(release)
				<-read
				tt.check(t, gotErr, panicked)
				require.NoError(t, <-written)
			})
		})
	}
}

func TestGSSConn_writeCountsSentData(t *testing.T) {
	t.Parallel()

	type args struct {
		token int // the size of every token
	}
	portions := []int{maxGSSPortion, maxGSSPortion, 1}

	// encodes makes gssapi turn the first n portions into tokens.
	encodes := func(ms *gssMocks, args args, n int) {
		for _, size := range portions[:n] {
			ms.gssapi.EXPECT().Encode(gomock.Len(size)).Return(make([]byte, args.token), nil)
		}
	}
	// takes makes the connection take n messages.
	takes := func(ms *gssMocks, args args, n int) *gomock.Call {
		size := gssHeadSize + args.token
		return ms.raw.EXPECT().Write(gomock.Len(size)).Return(size, nil).Times(n)
	}

	tests := map[string]struct {
		args       args
		setupMocks func(t *testing.T, args args) *gssMocks
		check      func(t *testing.T, sent int, gotErr error)
	}{
		"everything": {
			args: args{token: gssMaxTokenSize},
			setupMocks: func(t *testing.T, args args) *gssMocks {
				ms := newGSSMocks(t)
				encodes(ms, args, 3)
				takes(ms, args, 3)
				return ms
			},
			check: func(t *testing.T, sent int, gotErr error) {
				require.NoError(t, gotErr)
				require.Equal(t, 2*maxGSSPortion+1, sent)
			},
		},
		"connection fails at the first message": {
			args: args{token: gssMaxTokenSize},
			setupMocks: func(t *testing.T, args args) *gssMocks {
				ms := newGSSMocks(t)
				encodes(ms, args, 1)
				ms.raw.EXPECT().Write(gomock.Any()).Return(0, errUnitWrite)
				return ms
			},
			check: func(t *testing.T, sent int, gotErr error) {
				require.ErrorIs(t, gotErr, errUnitWrite)
				require.Zero(t, sent)
			},
		},
		"connection fails at the last message": {
			args: args{token: gssMaxTokenSize},
			setupMocks: func(t *testing.T, args args) *gssMocks {
				ms := newGSSMocks(t)
				encodes(ms, args, 3)
				ms.raw.EXPECT().Write(gomock.Any()).Return(0, errUnitWrite).After(takes(ms, args, 2))
				return ms
			},
			check: func(t *testing.T, sent int, gotErr error) {
				require.ErrorIs(t, gotErr, errUnitWrite)
				require.Equal(t, 2*maxGSSPortion, sent)
			},
		},
		"token too large": {
			args: args{token: gssMaxTokenSize + 1},
			setupMocks: func(t *testing.T, args args) *gssMocks {
				ms := newGSSMocks(t)
				encodes(ms, args, 1)
				return ms // nothing is written
			},
			check: func(t *testing.T, sent int, gotErr error) {
				require.ErrorIs(t, gotErr, errInvalidTokenSize)
				require.Zero(t, sent)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ms := tt.setupMocks(t, tt.args)
			conn := &gssConn{raw: ms.raw, gssapi: ms.gssapi, turn: make(chan struct{}, 1)}

			sent, gotErr := conn.Write(make([]byte, 2*maxGSSPortion+1))
			tt.check(t, sent, gotErr)
		})
	}
}
