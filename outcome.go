package proxyme

// The goroutines of a session run code of the package user: connections, listeners, GSSAPI, functions of Options.
// A panic there can be recovered only in the goroutine of Handle. So every goroutine begins in start, and a panic is
// one of the ways in which its work may end: whoever asks for the result gets the panic in its place, and so it
// travels from goroutine to goroutine until it is in that of Handle. If nobody asks any more, the outcome is dropped,
// whatever it is.

// outcome is how the work of a goroutine has ended.
type outcome struct {
	err      error
	panicked any // the value of the panic, nil if there was none
}

// result returns the error of the work, or panics as the work did.
func (o outcome) result() error {
	if o.panicked != nil {
		panic(o.panicked)
	}
	return o.err
}

// start runs work in a goroutine of its own and passes its outcome to deliver there. What deliver does beyond that is
// work that nobody asks for, so a panic of it is dropped.
func start(work func() error, deliver func(outcome)) {
	go func() {
		defer func() { _ = recover() }()

		var res outcome
		defer func() {
			res.panicked = recover()
			deliver(res)
		}()
		res.err = work()
	}()
}
