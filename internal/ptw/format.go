package ptw

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

func formatPassword(raw []byte, r Recipe) ([]byte, error) {
	switch r.Format {
	case Hex:
		out := make([]byte, hex.EncodedLen(len(raw)))

		hex.Encode(out, raw)

		clear(out[r.Length:])

		return out[:r.Length:r.Length], nil

	case Base64URL:
		enc := base64.RawURLEncoding

		out := make([]byte, enc.EncodedLen(len(raw)))

		enc.Encode(out, raw)

		clear(out[r.Length:])

		return out[:r.Length:r.Length], nil

	case Chars:
		return characterPassword(raw, r)
	}

	return nil, errors.New("unsupported output format")
}

func alphabetFor(class byte) string {
	switch class {
	case 'l':
		return "abcdefghijklmnopqrstuvwxyz"

	case 'u':
		return "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

	case 'd':
		return "0123456789"

	case 's':
		return "!@#$%^&*()-_=+[]{}:,.?"
	}

	return ""
}

type byteStream struct {
	key     []byte
	block   []byte
	offset  int
	counter uint32
}

func (s *byteStream) next() byte {
	if s.offset == len(s.block) {
		clear(s.block)

		s.counter++

		mac := hmac.New(sha256.New, s.key)

		mac.Write([]byte("ptw/v1/chars"))
		mac.Write(u32(s.counter))

		s.block = mac.Sum(nil)
		s.offset = 0
	}

	b := s.block[s.offset]
	s.offset++

	return b
}

func characterPassword(raw []byte, r Recipe) ([]byte, error) {
	var alphabet []byte
	var membership []byte

	for i := 0; i < len(r.Classes); i++ {
		class := alphabetFor(r.Classes[i])

		for j := 0; j < len(class); j++ {
			alphabet = append(alphabet, class[j])
			membership = append(membership, byte(1<<i))
		}
	}

	if len(alphabet) == 0 {
		return nil, errors.New("empty character alphabet")
	}

	stream := byteStream{
		key: raw,
	}

	defer func() {
		clear(stream.block)
	}()

	n := len(alphabet)
	limit := 256 - (256 % n)

	required := byte((1 << len(r.Classes)) - 1)

	candidate := make([]byte, r.Length)

	for attempt := 0; attempt < 100000; attempt++ {
		var seen byte

		for pos := 0; pos < r.Length; {
			b := int(stream.next())

			if b >= limit {
				continue
			}

			index := b % n

			candidate[pos] = alphabet[index]
			seen |= membership[index]

			pos++
		}

		if seen == required {
			return candidate, nil
		}

		clear(candidate)
	}

	clear(candidate)

	return nil, errors.New(
		"unable to satisfy character policy",
	)
}
