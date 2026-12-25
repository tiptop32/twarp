package socksprobe

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
)

func TestQuerySOAValidatesTCPResponse(t *testing.T) {
	for _, tt := range []struct {
		name    string
		change  func([]byte) []byte
		wantErr string
	}{
		{"case insensitive", func(b []byte) []byte { b[13] = 'I'; return b }, ""},
		{"compressed SOA", func(b []byte) []byte {
			b[7] = 1
			// Owner, primary server and mailbox all point to the question name.
			b = append(b, 0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 30, 0, 24, 0xc0, 12, 0xc0, 12)
			return append(b, make([]byte, 20)...)
		}, ""},
		{"wrong ID", func(b []byte) []byte { b[0] ^= 1; return b }, "header"},
		{"query echoed", func(b []byte) []byte { b[2] &^= 0x80; return b }, "header"},
		{"wrong opcode", func(b []byte) []byte { b[2] |= 0x08; return b }, "header"},
		{"truncated flag", func(b []byte) []byte { b[2] |= 0x02; return b }, "header"},
		{"wrong name", func(b []byte) []byte { b[13] = 'x'; return b }, "question"},
		{"wrong type", func(b []byte) []byte { b[len(b)-3] = 1; return b }, "question"},
		{"wrong class", func(b []byte) []byte { b[len(b)-1] = 3; return b }, "question"},
		{"missing answer", func(b []byte) []byte { b[7] = 1; return b }, "malformed"},
		{"trailing data", func(b []byte) []byte { return append(b, 0) }, "length"},
		{"short frame", func(b []byte) []byte { return b[:11] }, "short DNS frame"},
		{"closed tunnel", func([]byte) []byte { return nil }, "read DNS response"},
		{"refused", func(b []byte) []byte { b[3] = 5; return b }, "REFUSED"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer func() { _ = client.Close() }()
			go func() {
				defer func() { _ = server.Close() }()
				var size uint16
				if binary.Read(server, binary.BigEndian, &size) != nil || size < 17 {
					return
				}
				wire := make([]byte, size)
				if _, err := io.ReadFull(server, wire); err != nil {
					return
				}
				wire[2] |= 0x80 // QR: reply to the same question
				reply := tt.change(wire)
				if reply != nil && binary.Write(server, binary.BigEndian, uint16(len(reply))) == nil {
					_, _ = server.Write(reply)
				}
			}()
			code, err := QuerySOA(probeContext(t), client, "intra.example.")
			if tt.wantErr == "" {
				if err != nil || code != "NOERROR" {
					t.Fatalf("QuerySOA = %q, %v; want NOERROR", code, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("QuerySOA = %q, %v; want error containing %q", code, err, tt.wantErr)
			}
		})
	}
}
