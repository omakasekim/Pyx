package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// PostgresMaxIdentifierLen is PostgreSQL's NAMEDATALEN - 1 (63 bytes).
// PostgreSQL silently truncates role and database names longer than this,
// which can cause parser-induced privilege confusion when an upstream proxy
// or policy engine evaluates the full untruncated identifier.
const PostgresMaxIdentifierLen = 63

// AuthOk is the BackendAuthentication ('R') code indicating explicit auth success.
const AuthOk int32 = 0

// StartupErrorCode classifies startup validation / parser-confusion failures.
type StartupErrorCode string

const (
	StartupErrVersion         StartupErrorCode = "invalid_protocol_version"
	StartupErrMalformed       StartupErrorCode = "malformed_startup_frame"
	StartupErrTrailingBytes   StartupErrorCode = "trailing_bytes_after_terminator"
	StartupErrDuplicateKey    StartupErrorCode = "duplicate_parameter_key"
	StartupErrEmptyUser       StartupErrorCode = "empty_user_identifier"
	StartupErrIdentifierLimit StartupErrorCode = "identifier_exceeds_namedatalen"
	StartupErrControlChar     StartupErrorCode = "control_char_in_identifier"
)

// StartupValidationError is returned when a startup packet violates strict
// canonicalization or identifier-safety invariants.
type StartupValidationError struct {
	Code    StartupErrorCode
	Key     string
	Message string
}

func (e *StartupValidationError) Error() string {
	if e.Key != "" {
		return fmt.Sprintf("%s (%s): %s", e.Code, e.Key, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// ParseStartupParamsStrict strictly decodes and validates a PostgreSQL v3.x
// startup packet to prevent parser-induced privilege confusion across proxies
// and backends (duplicate keys, missing/extra terminators, empty user,
// control characters, and NAMEDATALEN > 63-byte silent truncation).
func ParseStartupParamsStrict(p *Packet) (map[string]string, error) {
	code, ok := StartupCode(p)
	// Any 3.x: the layout is the same, and the backend negotiates the minor version.
	if !ok || code>>16 != ProtocolVersion3>>16 {
		return nil, &StartupValidationError{
			Code:    StartupErrVersion,
			Message: "startup packet is not PostgreSQL protocol v3",
		}
	}

	rest := p.Payload[4:]
	if len(rest) == 0 {
		return nil, &StartupValidationError{
			Code:    StartupErrMalformed,
			Message: "startup packet missing parameter terminator",
		}
	}

	params := make(map[string]string)
	terminated := false

	for len(rest) > 0 {
		if rest[0] == 0 {
			rest = rest[1:]
			terminated = true
			break
		}

		keyEnd := bytes.IndexByte(rest, 0)
		if keyEnd <= 0 {
			return nil, &StartupValidationError{
				Code:    StartupErrMalformed,
				Message: "unterminated parameter key",
			}
		}
		key := string(rest[:keyEnd])
		rest = rest[keyEnd+1:]

		valEnd := bytes.IndexByte(rest, 0)
		if valEnd < 0 {
			return nil, &StartupValidationError{
				Code:    StartupErrMalformed,
				Key:     key,
				Message: "unterminated parameter value",
			}
		}
		val := string(rest[:valEnd])
		rest = rest[valEnd+1:]

		if _, exists := params[key]; exists {
			return nil, &StartupValidationError{
				Code:    StartupErrDuplicateKey,
				Key:     key,
				Message: "duplicate startup parameter key is ambiguous across parsers",
			}
		}

		if key == "user" || key == "database" {
			if len(val) > PostgresMaxIdentifierLen {
				return nil, &StartupValidationError{
					Code:    StartupErrIdentifierLimit,
					Key:     key,
					Message: fmt.Sprintf("identifier length %d exceeds PostgreSQL NAMEDATALEN-1 (%d)", len(val), PostgresMaxIdentifierLen),
				}
			}
		}
		if key == "user" || key == "database" || key == "application_name" {
			if hasControlChar(val) {
				return nil, &StartupValidationError{
					Code:    StartupErrControlChar,
					Key:     key,
					Message: "identifier contains ASCII control character",
				}
			}
		}

		params[key] = val
	}

	if !terminated {
		return nil, &StartupValidationError{
			Code:    StartupErrMalformed,
			Message: "startup parameter list missing final NUL terminator",
		}
	}
	if len(rest) > 0 {
		return nil, &StartupValidationError{
			Code:    StartupErrTrailingBytes,
			Message: fmt.Sprintf("startup packet has %d trailing byte(s) after terminator", len(rest)),
		}
	}

	if user, ok := params["user"]; !ok || user == "" {
		return nil, &StartupValidationError{
			Code:    StartupErrEmptyUser,
			Key:     "user",
			Message: "startup packet must supply a non-empty user parameter",
		}
	}

	return params, nil
}

// ExtractAuthCode decodes the 32-bit authentication status code from a
// BackendAuthentication ('R') packet.
func ExtractAuthCode(p *Packet) (int32, bool) {
	if p == nil || p.Type != BackendAuthentication || len(p.Payload) < 4 {
		return 0, false
	}
	return int32(binary.BigEndian.Uint32(p.Payload[:4])), true
}

// BuildRawStartupPacket constructs a startup packet from explicit key/value
// pairs in exact wire order (allowing duplicate keys for differential testing).
func BuildRawStartupPacket(pairs [][2]string, trailing []byte) *Packet {
	var buf bytes.Buffer
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], uint32(ProtocolVersion3))
	buf.Write(ver[:])
	for _, kv := range pairs {
		buf.WriteString(kv[0])
		buf.WriteByte(0)
		buf.WriteString(kv[1])
		buf.WriteByte(0)
	}
	buf.WriteByte(0)
	if len(trailing) > 0 {
		buf.Write(trailing)
	}
	body := buf.Bytes()
	return &Packet{
		Type:    0,
		Length:  int32(len(body) + 4),
		Payload: body,
	}
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

// IsStartupValidationError reports whether err is a *StartupValidationError.
func IsStartupValidationError(err error) bool {
	var target *StartupValidationError
	return errors.As(err, &target)
}
