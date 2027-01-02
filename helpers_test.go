package proxyme

import (
	"bytes"
	"errors"

	"go.uber.org/mock/gomock"
)

var (
	errUnitRead  = errors.New("read failed")
	errUnitWrite = errors.New("write failed")
)

// step is the result of one Read.
type step struct {
	data string
	err  error
}

// expectReads makes the Reads of the connection return the given results one after another. One more Read or one less
// fails the test.
func expectReads(conn *MockConn, steps ...step) {
	calls := make([]any, len(steps))
	for i, s := range steps {
		calls[i] = conn.EXPECT().Read(gomock.Any()).
			DoAndReturn(func(p []byte) (int, error) { return copy(p, s.data), s.err })
	}
	gomock.InOrder(calls...)
}

// expectData makes the connection bring the data and then io.EOF, in whatever pieces it is read.
func expectData(conn *MockConn, data []byte) {
	conn.EXPECT().Read(gomock.Any()).DoAndReturn(bytes.NewReader(data).Read).MinTimes(1)
}
