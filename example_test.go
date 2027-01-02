package proxyme_test

import (
	"log"
	"net"
	"time"

	"github.com/dblokhin/proxyme"
)

// A server for many clients at once. README.md has the same program.
func Example() {
	socks5, err := proxyme.New(proxyme.Options{
		AllowNoAuth: true, // everybody who reaches the address below may use the proxy
	})
	if err != nil {
		log.Fatal(err)
	}

	ls, err := net.Listen("tcp", "127.0.0.1:1080")
	if err != nil {
		log.Fatal(err)
	}

	for {
		conn, err := ls.Accept()
		if err != nil {
			// for example too many open files: the sessions that are running go on
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}

		// Handle closes conn
		go socks5.Handle(conn, func(err error) {
			// %q, because the error may contain a domain name that the client has sent, with a line break in it
			log.Printf("%s: %q", conn.RemoteAddr(), err)
		})
	}
}
