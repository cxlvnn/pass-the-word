package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/cxlvnn/ptw/internal/ptw"
	"golang.org/x/term"
)

func readCredentials(stdin bool) ([]byte, []byte, error) {
	fd := int(os.Stdin.Fd())

	if stdin {
		if term.IsTerminal(fd) {
			return nil, nil, errors.New(
				"--stdin requires redirected input",
			)
		}

		return readCredentialLines(os.Stdin)
	}

	if !term.IsTerminal(fd) {
		return nil, nil, errors.New(
			"interactive input requires a terminal; use --stdin for redirected input",
		)
	}

	fmt.Fprint(os.Stderr, "Memorable password: ")

	password, err := term.ReadPassword(fd)

	fmt.Fprintln(os.Stderr)

	if err != nil {
		clear(password)

		return nil, nil, errors.New(
			"could not read memorable password",
		)
	}

	fmt.Fprint(os.Stderr, "Secret key: ")

	secret, err := term.ReadPassword(fd)

	fmt.Fprintln(os.Stderr)

	if err != nil {
		clear(password)
		clear(secret)

		return nil, nil, errors.New(
			"could not read secret key",
		)
	}

	return password, secret, nil
}

func readCredentialLines(r io.Reader) ([]byte, []byte, error) {
	scanner := bufio.NewScanner(r)

	buffer := make([]byte, ptw.MaxInputBytes+2)
	defer clear(buffer)

	scanner.Buffer(buffer, len(buffer))

	read := func() ([]byte, error) {
		if !scanner.Scan() {
			return nil, errors.New(
				"expected two valid credential lines",
			)
		}

		line := scanner.Bytes()

		if len(line) > ptw.MaxInputBytes {
			return nil, errors.New(
				"credential line is too long",
			)
		}

		return append([]byte(nil), line...), nil
	}

	password, err := read()
	if err != nil {
		return nil, nil, err
	}

	secret, err := read()
	if err != nil {
		clear(password)

		return nil, nil, err
	}

	if scanner.Scan() || scanner.Err() != nil {
		clear(password)
		clear(secret)

		return nil, nil, errors.New(
			"expected exactly two credential lines",
		)
	}

	return password, secret, nil
}
