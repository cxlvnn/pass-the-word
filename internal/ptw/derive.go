package ptw

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"

	"golang.org/x/crypto/argon2"
)

func Generate(in Inputs, r Recipe) ([]byte, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}

	if err := r.Validate(); err != nil {
		return nil, err
	}

	raw, err := derive(in, r)
	if err != nil {
		return nil, err
	}
	defer clear(raw)

	return formatPassword(raw, r)
}

func derive(in Inputs, r Recipe) ([]byte, error) {
	policy := formattingPolicy(r)
	defer clear(policy)

	switch r.Algorithm {
	case Argon2id:
		password := frame(
			[]byte("ptw/v1/argon2id/password"),
			in.Password,
			in.Secret,
		)
		defer clear(password)

		saltInput := frame(
			[]byte("ptw/v1/argon2id/salt"),
			in.Website,
			in.Account,
			in.Context,
			policy,
		)
		defer clear(saltInput)

		salt := sha256.Sum256(saltInput)
		defer clear(salt[:])

		result := argon2.IDKey(
			password,
			salt[:],
			uint32(r.Iterations),
			uint32(r.Memory),
			uint8(r.Parallelism),
			uint32(r.Bytes),
		)

		return result, nil

	case HMACSHA256:
		mac := hmac.New(sha256.New, in.Secret)

		if len(in.Website) == 0 &&
			len(in.Account) == 0 &&
			len(in.Context) == 0 &&
			len(policy) == 0 {

			mac.Write(in.Password)
		} else {
			message := frame(
				[]byte("ptw/v1/hmac-sha256"),
				in.Password,
				in.Website,
				in.Account,
				in.Context,
				policy,
			)
			defer clear(message)

			mac.Write([]byte{0xff})
			mac.Write(message)
		}

		return mac.Sum(nil), nil

	case SHA256:
		message := frame(
			[]byte("ptw/v1/sha256"),
			in.Password,
			in.Secret,
			in.Website,
			in.Account,
			in.Context,
			policy,
		)
		defer clear(message)

		sum := sha256.Sum256(message)

		return sum[:], nil
	}

	return nil, errors.New("unsupported algorithm")
}
