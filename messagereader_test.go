package proxyme

import (
	"errors"
	"io"
	"testing"
)

func TestMessageReader(t *testing.T) {
	tests := []struct {
		name  string
		steps []step // what the Reads of the source return
		parts []int  // sizes of the parts that are asked for, only the last one may fail
		n     int64
		err   error
	}{
		{name: "parts in any pieces", steps: []step{{"a", nil}, {"b", nil}, {"cd", nil}}, parts: []int{2, 2}, n: 4},
		{name: "last part with end", steps: []step{{"ab", nil}, {"c", io.EOF}}, parts: []int{2, 1}, n: 3},
		{name: "empty part needs no Read", steps: []step{{"ab", nil}}, parts: []int{2, 0}, n: 2},
		{name: "end before the message", steps: []step{{"", io.EOF}}, parts: []int{2}, err: io.EOF},
		{name: "end inside a part", steps: []step{{"a", nil}, {"", io.EOF}}, parts: []int{2}, n: 1,
			err: io.ErrUnexpectedEOF},
		{name: "end between parts", steps: []step{{"ab", nil}, {"", io.EOF}}, parts: []int{2, 1}, n: 2,
			err: io.ErrUnexpectedEOF},
		{name: "failure inside the message", steps: []step{{"ab", nil}, {"", errUnitRead}}, parts: []int{2, 1}, n: 2,
			err: errUnitRead},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			message := messageReader{src: &script{t, tt.steps}}

			var err error
			for i, size := range tt.parts {
				if err != nil {
					t.Fatalf("part %d: %v", i-1, err)
				}
				_, err = message.next(size)
			}

			if !errors.Is(err, tt.err) {
				t.Errorf("error: %v, want %v", err, tt.err)
			}
			if message.n != tt.n {
				t.Errorf("n: %d, want %d", message.n, tt.n)
			}
		})
	}
}
