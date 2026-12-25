package socksprobe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// QuerySOA checks for a DNS reply on an already connected TCP tunnel.
// A negative answer proves the exchange worked, not that a host resolves.
func QuerySOA(ctx context.Context, conn net.Conn, domain string) (string, error) {
	defer setDeadline(ctx, conn)()
	name, err := dnsmessage.NewName(domain)
	if err != nil {
		return "", fmt.Errorf("invalid DNS name: %w", err)
	}
	var id [2]byte
	_, _ = rand.Read(id[:])
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET}},
	}
	if err := writeDNSFrame(conn, &query); err != nil {
		return "", fmt.Errorf("send DNS query: %w", err)
	}
	wire, err := readDNSFrame(conn)
	if err != nil {
		return "", fmt.Errorf("read DNS response: %w", err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(wire); err != nil {
		return "", fmt.Errorf("malformed DNS response: %w", err)
	}
	if !reply.Response || reply.OpCode != query.OpCode || reply.Truncated || reply.ID != query.ID {
		return "", errors.New("invalid DNS response header")
	}
	if len(reply.Questions) != 1 || reply.Questions[0].Type != dnsmessage.TypeSOA || reply.Questions[0].Class != dnsmessage.ClassINET ||
		!strings.EqualFold(reply.Questions[0].Name.String(), domain) {
		return "", errors.New("DNS response question mismatch")
	}
	if !validDNSLength(wire, &reply) {
		return "", errors.New("malformed DNS response length")
	}
	for _, rr := range reply.Additionals {
		if rr.Header.Type == dnsmessage.TypeOPT {
			reply.RCode = rr.Header.ExtendedRCode(reply.RCode)
		}
	}
	switch reply.RCode {
	case dnsmessage.RCodeSuccess:
		return "NOERROR", nil
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN", nil
	case dnsmessage.RCodeServerFailure:
		return "", errors.New("DNS server returned SERVFAIL")
	case dnsmessage.RCodeRefused:
		return "", errors.New("DNS server returned REFUSED")
	default:
		return "", fmt.Errorf("DNS server returned %s", reply.RCode)
	}
}

func writeDNSFrame(conn net.Conn, msg *dnsmessage.Message) error {
	frame, err := msg.AppendPack(make([]byte, 2, 288))
	if err != nil {
		return err
	}
	binary.BigEndian.PutUint16(frame, uint16(len(frame)-2))
	_, err = conn.Write(frame)
	return err
}

func readDNSFrame(conn net.Conn) ([]byte, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(conn, prefix[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint16(prefix[:])
	if size < 12 {
		return nil, fmt.Errorf("short DNS frame (%d bytes)", size)
	}
	wire := make([]byte, size)
	_, err := io.ReadFull(conn, wire)
	return wire, err
}

// Unpack validates names and decodes records but ignores trailing bytes and
// can advance past the frame on a bogus final RDLENGTH. Check the wire end
// using the encoded names (compression pointers occupy two bytes).
func validDNSLength(wire []byte, reply *dnsmessage.Message) bool {
	off := 12
	skipName := func() {
		for off < len(wire) {
			n := int(wire[off])
			off++
			if n == 0 {
				return
			}
			if n >= 0xc0 {
				off++
				return
			}
			off += n
		}
	}
	skipName()
	off += 4 // question type and class
	for _, section := range [][]dnsmessage.Resource{reply.Answers, reply.Authorities, reply.Additionals} {
		for i := range section {
			skipName()
			off += 10 + int(section[i].Header.Length)
		}
	}
	return off == len(wire)
}
