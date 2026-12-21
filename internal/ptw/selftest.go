package ptw

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
)

func SelfTest() error {
	if err := testFrame(); err != nil {
		return err
	}

	if err := testSHA256(); err != nil {
		return err
	}

	if err := testHMAC(); err != nil {
		return err
	}

	if err := testArgonDeterminism(); err != nil {
		return err
	}

	return nil
}

func testFrame() error {
	got := frame(
		[]byte("ab"),
		[]byte("c"),
	)

	want, err := hex.DecodeString(
		"0000000261620000000163",
	)
	if err != nil {
		return errors.New("invalid framing test fixture")
	}

	if subtle.ConstantTimeCompare(got, want) != 1 {
		return errors.New("framing self-test failed")
	}

	return nil
}

func testSHA256() error {
	sum := sha256.Sum256([]byte("abc"))

	want, err := hex.DecodeString(
		"ba7816bf8f01cfea414140de5dae2223" +
			"b00361a396177a9cb410ff61f20015ad",
	)
	if err != nil {
		return errors.New("invalid SHA-256 test fixture")
	}

	if subtle.ConstantTimeCompare(sum[:], want) != 1 {
		return errors.New("SHA-256 self-test failed")
	}

	return nil
}

func testHMAC() error {
	r, err := NamedRecipe("hmac-v1")
	if err != nil {
		return err
	}

	r.Format = Hex
	r.Length = 64

	in := Inputs{
		Password: []byte(
			"The quick brown fox jumps over the lazy dog",
		),
		Secret: []byte("key"),
	}

	got, err := Generate(in, r)
	if err != nil {
		return err
	}
	defer clear(got)

	want := []byte(
		"f7bc83f430538424b13298e6aa6fb143" +
			"ef4d59a14946175997479dbc2d1a3cd8",
	)

	if subtle.ConstantTimeCompare(got, want) != 1 {
		return errors.New("HMAC-SHA256 self-test failed")
	}

	return nil
}

func testArgonDeterminism() error {
	r := DefaultRecipe()

	in := Inputs{
		Password: []byte("PTW public test password"),
		Secret:   []byte("PTW public test key"),
		Website:  []byte("example.test"),
		Account:  []byte("test"),
	}

	first, err := Generate(in, r)
	if err != nil {
		return err
	}
	defer clear(first)

	second, err := Generate(in, r)
	if err != nil {
		return err
	}
	defer clear(second)

	if subtle.ConstantTimeCompare(first, second) != 1 {
		return errors.New(
			"Argon2id determinism self-test failed",
		)
	}

	if len(first) != 43 {
		return errors.New(
			"Argon2id output length self-test failed",
		)
	}

	return nil
}
