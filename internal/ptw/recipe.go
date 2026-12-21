package ptw

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	SpecVersion = "v1"

	Argon2id   = "argon2id"
	HMACSHA256 = "hmac-sha256"
	SHA256     = "sha256"

	Base64URL = "base64url"
	Hex       = "hex"
	Chars     = "chars"

	DefaultClasses = "luds"
)

type Recipe struct {
	Algorithm   string
	Memory      int
	Iterations  int
	Parallelism int
	Bytes       int
	Format      string
	Length      int
	Classes     string
}

func DefaultRecipe() Recipe {
	return Recipe{
		Algorithm:   Argon2id,
		Memory:      65536,
		Iterations:  3,
		Parallelism: 1,
		Bytes:       32,
		Format:      Base64URL,
		Length:      43,
	}
}

func NamedRecipe(name string) (Recipe, error) {
	r := DefaultRecipe()

	switch name {
	case "default-v1":
		return r, nil

	case "chars-v1":
		r.Format = Chars
		r.Length = 24
		r.Classes = DefaultClasses
		return r, nil

	case "hmac-v1":
		r.Algorithm = HMACSHA256

	case "sha256-v1":
		r.Algorithm = SHA256

	default:
		return Recipe{}, errors.New("unknown recipe")
	}

	r.Memory = 0
	r.Iterations = 0
	r.Parallelism = 0

	return r, nil
}

func CanonicalClasses(s string) (string, error) {
	if s == "" {
		return "", errors.New("at least one character class is required")
	}

	for _, c := range s {
		if !strings.ContainsRune(DefaultClasses, c) {
			return "", errors.New("invalid character class")
		}
	}

	var result strings.Builder

	for _, c := range DefaultClasses {
		if strings.ContainsRune(s, c) {
			result.WriteRune(c)
		}
	}

	return result.String(), nil
}

func (r Recipe) FullLength() int {
	switch r.Format {
	case Hex:
		return r.Bytes * 2

	case Base64URL:
		return (r.Bytes*8 + 5) / 6

	case Chars:
		return 24
	}

	return 0
}

func (r Recipe) Validate() error {
	switch r.Algorithm {
	case Argon2id:
		if r.Memory < 8192 || r.Memory > 524288 {
			return errors.New(
				"memory must be between 8192 and 524288 KiB",
			)
		}

		if r.Iterations < 1 || r.Iterations > 20 {
			return errors.New(
				"iterations must be between 1 and 20",
			)
		}

		if r.Parallelism < 1 || r.Parallelism > 16 {
			return errors.New(
				"parallelism must be between 1 and 16",
			)
		}

		if r.Bytes < 16 || r.Bytes > 64 {
			return errors.New(
				"derived bytes must be between 16 and 64",
			)
		}

	case HMACSHA256, SHA256:
		if r.Memory != 0 ||
			r.Iterations != 0 ||
			r.Parallelism != 0 ||
			r.Bytes != 32 {
			return errors.New(
				"fast algorithms require zero Argon2 parameters and 32 bytes",
			)
		}

	default:
		return errors.New("unsupported algorithm")
	}

	switch r.Format {
	case Base64URL, Hex:
		if r.Classes != "" {
			return errors.New(
				"character classes require chars format",
			)
		}

		if r.Length < 8 || r.Length > r.FullLength() {
			return errors.New(
				"invalid encoded password length",
			)
		}

	case Chars:
		classes, err := CanonicalClasses(r.Classes)
		if err != nil {
			return err
		}

		if classes != r.Classes {
			return errors.New(
				"character classes must be canonical",
			)
		}

		if r.Length < 8 || r.Length > 256 {
			return errors.New(
				"character password length must be between 8 and 256",
			)
		}

	default:
		return errors.New("unsupported output format")
	}

	return nil
}

func (r Recipe) String() string {
	classes := r.Classes
	if classes == "" {
		classes = "-"
	}

	return fmt.Sprintf(
		"%s:%s:%d:%d:%d:%d:%s:%d:%s",
		SpecVersion,
		r.Algorithm,
		r.Memory,
		r.Iterations,
		r.Parallelism,
		r.Bytes,
		r.Format,
		r.Length,
		classes,
	)
}

func ParseRecipe(s string) (Recipe, error) {
	if !strings.Contains(s, ":") {
		return NamedRecipe(s)
	}

	parts := strings.Split(s, ":")

	if len(parts) != 9 || parts[0] != SpecVersion {
		return Recipe{}, errors.New(
			"invalid or unsupported recipe descriptor",
		)
	}

	r := Recipe{
		Algorithm: parts[1],
		Format:    parts[6],
		Classes:   parts[8],
	}

	if r.Classes == "-" {
		r.Classes = ""
	}

	fields := []struct {
		index int
		value *int
	}{
		{2, &r.Memory},
		{3, &r.Iterations},
		{4, &r.Parallelism},
		{5, &r.Bytes},
		{7, &r.Length},
	}

	for _, field := range fields {
		n, err := strconv.Atoi(parts[field.index])
		if err != nil {
			return Recipe{}, errors.New(
				"invalid recipe parameter",
			)
		}
		*field.value = n
	}

	if err := r.Validate(); err != nil {
		return Recipe{}, err
	}

	if r.String() != s {
		return Recipe{}, errors.New(
			"recipe descriptor is not canonical",
		)
	}

	return r, nil
}
