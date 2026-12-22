package protocol

import (
	"bytes"
	"encoding/binary"
	"io"
	"runtime"
	"testing"
)

// A peer that announces a 64 MB message and then sends 10 bytes must not make
// Pyx allocate the announced size up front: before authentication anyone can
// open connections and send such headers.
func TestReadPacketDoesNotPreallocateAnnouncedLength(t *testing.T) {
	var hdr [5]byte
	hdr[0] = 'Q'
	binary.BigEndian.PutUint32(hdr[1:], 64<<20)
	input := append(hdr[:], []byte("SELECT 1;\x00")...)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := ReadPacket(bytes.NewReader(input))
	runtime.ReadMemStats(&after)
	if err != io.ErrUnexpectedEOF {
		t.Fatalf("err = %v, want io.ErrUnexpectedEOF", err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 1<<20 {
		t.Fatalf("allocated %d bytes for a 10-byte truncated message", got)
	}
}

func TestReadPacketLargePayloadRoundTrip(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 3<<20+17)
	pkt := &Packet{Type: 'd', Length: int32(len(body) + 4), Payload: body}
	var buf bytes.Buffer
	if _, err := pkt.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPacket(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != 'd' || !bytes.Equal(got.Payload, body) {
		t.Fatalf("payload mismatch: type %q len %d", got.Type, len(got.Payload))
	}
}

func FuzzReadPacket(f *testing.F) {
	f.Add([]byte("Q\x00\x00\x00\x0dSELECT 1;\x00"))
	f.Add([]byte("P\x00\x00\x00\x10s\x00SELECT 1\x00\x00\x00"))
	f.Add([]byte("B\x00\x00\x00\x0cp\x00s\x00\x00\x00\x00\x00"))
	f.Add([]byte("E\x00\x00\x00\x09p\x00\x00\x00\x00\x00"))
	f.Add([]byte("C\x00\x00\x00\x06Ss"))
	f.Add([]byte("Z\x00\x00\x00\x05I"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		for {
			p, err := ReadPacket(r)
			if err != nil {
				return
			}
			_, _ = p.ExtractQuery()
			_, _, _, _ = p.ExtractParse()
			_, _, _ = p.ExtractBind()
			_, _, _ = p.ExtractExecute()
			_, _, _ = p.ExtractClose()
			_, _ = p.ExtractReadyForQuery()
			_, _ = ParseErrorResponse(p)
			_, _ = ExtractAuthCode(p)
		}
	})
}

func FuzzStartupPacket(f *testing.F) {
	f.Add(BuildStartupPacket(map[string]string{"user": "app", "database": "db"}).Payload)
	f.Add([]byte{0, 3, 0, 0, 'u', 's', 'e', 'r', 0, 'a', 0, 'u', 's', 'e', 'r', 0, 'b', 0, 0})
	f.Fuzz(func(t *testing.T, payload []byte) {
		p := &Packet{Length: int32(len(payload) + 4), Payload: payload}
		_, _ = StartupCode(p)
		_ = ParseStartupParams(p)
		params, err := ParseStartupParamsStrict(p)
		if err == nil {
			if params["user"] == "" {
				t.Fatalf("strict parse accepted a startup packet without user: %q", payload)
			}
			for _, k := range []string{"user", "database", "application_name"} {
				if hasControlChar(params[k]) {
					t.Fatalf("strict parse accepted control characters in %s: %q", k, params[k])
				}
			}
			if len(params["user"]) > PostgresMaxIdentifierLen || len(params["database"]) > PostgresMaxIdentifierLen {
				t.Fatalf("strict parse accepted an over-long name: %q", payload)
			}
		}
	})
}

func TestReadPacketLimit(t *testing.T) {
	small := []byte("p\x00\x00\x00\x0bhunter\x00")
	if p, err := ReadPacketLimit(bytes.NewReader(small), 7); err != nil || string(p.Payload) != "hunter\x00" {
		t.Fatalf("7-byte body under a 7-byte limit: %v %+v", err, p)
	}
	if _, err := ReadPacketLimit(bytes.NewReader(small), 6); err != ErrInvalidPacketLen {
		t.Fatalf("7-byte body over a 6-byte limit: err = %v", err)
	}
	var hdr [5]byte
	hdr[0] = 'p'
	binary.BigEndian.PutUint32(hdr[1:], MaxPreAuthMessageSize+5)
	if _, err := ReadPacketLimit(bytes.NewReader(hdr[:]), MaxPreAuthMessageSize); err != ErrInvalidPacketLen {
		t.Fatalf("over pre-auth limit: err = %v", err)
	}
	binary.BigEndian.PutUint32(hdr[1:], 0x80000000) // negative int32 length
	if _, _, err := ReadHeader(bytes.NewReader(hdr[:])); err != ErrInvalidPacketLen {
		t.Fatalf("negative length: err = %v", err)
	}
}

// FuzzReadHeaderBody checks that the split header/body reader and the
// streaming header writer agree with ReadPacket and Packet.WriteTo.
func FuzzReadHeaderBody(f *testing.F) {
	f.Add([]byte("Q\x00\x00\x00\x0dSELECT 1;\x00"), 64)
	f.Add([]byte("d\x00\x00\x00\x04"), 0)
	f.Add([]byte("D\x7f\xff\xff\xff"), 1<<20)
	f.Fuzz(func(t *testing.T, data []byte, limit int) {
		if limit < 0 {
			limit = -limit
		}
		want, wantErr := ReadPacket(bytes.NewReader(data))
		typ, n, err := ReadHeader(bytes.NewReader(data))
		if err == nil && n <= MaxMessageSize {
			got, gotErr := ReadBody(bytes.NewReader(data[5:]), typ, n)
			if (gotErr == nil) != (wantErr == nil) {
				t.Fatalf("ReadBody err %v, ReadPacket err %v", gotErr, wantErr)
			}
			if gotErr == nil && (got.Type != want.Type || got.Length != want.Length || !bytes.Equal(got.Payload, want.Payload)) {
				t.Fatalf("ReadBody %+v != ReadPacket %+v", got, want)
			}
		}
		if p, err := ReadPacketLimit(bytes.NewReader(data), limit); err == nil && p.Type != 0 { // Type 0 means a startup packet to WriteTo
			if len(p.Payload) > limit {
				t.Fatalf("ReadPacketLimit(%d) returned %d bytes", limit, len(p.Payload))
			}
			var a, b bytes.Buffer
			_, _ = p.WriteTo(&a)
			_ = WriteHeader(&b, p.Type, len(p.Payload))
			b.Write(p.Payload)
			if !bytes.Equal(a.Bytes(), b.Bytes()) {
				t.Fatalf("WriteHeader framing differs from WriteTo")
			}
		}
	})
}
