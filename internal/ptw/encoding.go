package ptw

import (
	"bytes"
	"encoding/binary"
	"errors"
	"unicode/utf8"
)

const MaxInputBytes = 4096

type Inputs struct {
	Password []byte
	Secret   []byte
	Website  []byte
	Account  []byte
	Context  []byte
}

func (in Inputs) Validate() error {
	if len(in.Password) == 0 || len(in.Secret) == 0 {
		return errors.New(
			"both mandatory inputs must be non-empty",
		)
	}

	fields := [][]byte{
		in.Password,
		in.Secret,
		in.Website,
		in.Account,
		in.Context,
	}

	for _, field := range fields {
		if len(field) > MaxInputBytes {
			return errors.New(
				"an input exceeds the maximum permitted length",
			)
		}

		if !utf8.Valid(field) {
			return errors.New(
				"all inputs must be valid UTF-8",
			)
		}

		if bytes.IndexAny(field, "\x00\r\n") >= 0 {
			return errors.New(
				"inputs cannot contain NUL or line breaks",
			)
		}
	}

	return nil
}

func u32(n uint32) []byte {
	var b [4]byte

	binary.BigEndian.PutUint32(b[:], n)

	return b[:]
}

func frame(parts ...[]byte) []byte {
	size := 0

	for _, part := range parts {
		size += 4 + len(part)
	}

	out := make([]byte, 0, size)

	for _, part := range parts {
		out = append(out, u32(uint32(len(part)))...)
		out = append(out, part...)
	}

	return out
}

func formattingPolicy(r Recipe) []byte {
	if r.Format != Chars && r.Length == r.FullLength() {
		return nil
	}

	return frame(
		[]byte("ptw/v1/format"),
		[]byte(r.Format),
		u32(uint32(r.Length)),
		[]byte(r.Classes),
	)
}
