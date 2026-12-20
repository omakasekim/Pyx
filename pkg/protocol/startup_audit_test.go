package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func TestParseStartupParamsStrict_Valid(t *testing.T) {
	maxUser := strings.Repeat("a", PostgresMaxIdentifierLen)
	maxDB := strings.Repeat("d", PostgresMaxIdentifierLen)
	pkt := BuildRawStartupPacket([][2]string{
		{"user", maxUser},
		{"database", maxDB},
		{"application_name", "pyx-audit-test"},
	}, nil)

	params, err := ParseStartupParamsStrict(pkt)
	if err != nil {
		t.Fatalf("expected valid startup packet, got error: %v", err)
	}
	if params["user"] != maxUser || params["database"] != maxDB {
		t.Fatalf("unexpected params: %+v", params)
	}
}

func TestParseStartupParamsStrict_RejectsParserConfusion(t *testing.T) {
	tests := []struct {
		name string
		pkt  *Packet
		code StartupErrorCode
		key  string
	}{
		{
			name: "duplicate user key",
			pkt: BuildRawStartupPacket([][2]string{
				{"user", "alice"},
				{"user", "postgres"},
			}, nil),
			code: StartupErrDuplicateKey,
			key:  "user",
		},
		{
			name: "duplicate database key",
			pkt: BuildRawStartupPacket([][2]string{
				{"user", "alice"},
				{"database", "app"},
				{"database", "template1"},
			}, nil),
			code: StartupErrDuplicateKey,
			key:  "database",
		},
		{
			name: "oversized user triggers namedatalen truncation",
			pkt: BuildRawStartupPacket([][2]string{
				{"user", strings.Repeat("u", PostgresMaxIdentifierLen+1)},
			}, nil),
			code: StartupErrIdentifierLimit,
			key:  "user",
		},
		{
			name: "oversized database triggers namedatalen truncation",
			pkt: BuildRawStartupPacket([][2]string{
				{"user", "alice"},
				{"database", strings.Repeat("d", PostgresMaxIdentifierLen+1)},
			}, nil),
			code: StartupErrIdentifierLimit,
			key:  "database",
		},
		{
			name: "empty user rejected",
			pkt: BuildRawStartupPacket([][2]string{
				{"user", ""},
				{"database", "app"},
			}, nil),
			code: StartupErrEmptyUser,
			key:  "user",
		},
		{
			name: "missing user rejected",
			pkt: BuildRawStartupPacket([][2]string{
				{"database", "app"},
			}, nil),
			code: StartupErrEmptyUser,
			key:  "user",
		},
		{
			name: "control char in user rejected",
			pkt: BuildRawStartupPacket([][2]string{
				{"user", "alice\nadmin"},
			}, nil),
			code: StartupErrControlChar,
			key:  "user",
		},
		{
			name: "trailing bytes after terminator rejected",
			pkt: BuildRawStartupPacket([][2]string{
				{"user", "alice"},
			}, []byte("EXTRA")),
			code: StartupErrTrailingBytes,
		},
		{
			name: "missing final terminator rejected",
			pkt: func() *Packet {
				var buf bytes.Buffer
				var ver [4]byte
				binary.BigEndian.PutUint32(ver[:], uint32(ProtocolVersion3))
				buf.Write(ver[:])
				buf.WriteString("user\x00alice\x00")
				b := buf.Bytes()
				return &Packet{Type: 0, Length: int32(len(b) + 4), Payload: b}
			}(),
			code: StartupErrMalformed,
		},
		{
			name: "invalid protocol version rejected",
			pkt: &Packet{
				Type:    0,
				Length:  8,
				Payload: []byte{0, 2, 0, 0},
			},
			code: StartupErrVersion,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseStartupParamsStrict(tc.pkt)
			if err == nil {
				t.Fatalf("expected error %s, got nil", tc.code)
			}
			var se *StartupValidationError
			if !errors.As(err, &se) {
				t.Fatalf("expected *StartupValidationError, got %T: %v", err, err)
			}
			if se.Code != tc.code {
				t.Fatalf("expected code %s, got %s (%v)", tc.code, se.Code, se)
			}
			if tc.key != "" && se.Key != tc.key {
				t.Fatalf("expected key %q, got %q", tc.key, se.Key)
			}
		})
	}
}

func TestExtractAuthCode(t *testing.T) {
	p := &Packet{
		Type:    BackendAuthentication,
		Length:  8,
		Payload: []byte{0, 0, 0, 0},
	}
	code, ok := ExtractAuthCode(p)
	if !ok || code != AuthOk {
		t.Fatalf("expected AuthOk (0), got (%d, %v)", code, ok)
	}
	if _, ok := ExtractAuthCode(&Packet{Type: MsgQuery, Payload: []byte{0, 0, 0, 0}}); ok {
		t.Fatal("expected false for non-authentication packet")
	}
}

func TestParseStartupParamsStrict_AcceptsProtocol32(t *testing.T) {
	pkt := BuildRawStartupPacket([][2]string{{"user", "alice"}}, nil)
	binary.BigEndian.PutUint32(pkt.Payload[:4], 3<<16|2)
	params, err := ParseStartupParamsStrict(pkt)
	if err != nil || params["user"] != "alice" {
		t.Fatalf("protocol 3.2 startup refused: %v %v", params, err)
	}
}
