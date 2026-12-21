package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/cxlvnn/ptw/internal/ptw"
)

const version = "0.1.0"

const helpText = `Pass the Word Manager

Usage:
  ptw generate [options]
  ptw algorithms
  ptw recipes
  ptw test
  ptw version
  ptw help

Generation options:
  --website STRING       Website or service identifier
  --account STRING       Account identifier
  --context STRING       Additional context

  --recipe STRING        Named or canonical recipe
  --algorithm STRING     argon2id, hmac-sha256, sha256

  --memory N             Argon2 memory in KiB
  --iterations N         Argon2 iterations
  --parallelism N        Argon2 parallelism
  --bytes N              Derived key size in bytes

  --format STRING        base64url, hex, chars
  --length N             Password length in characters
  --classes STRING       Character classes: l, u, d, s

  --stdin                Read exactly two credential lines
  --describe             Print recipe without reading credentials

Examples:
  ptw generate
  ptw generate --website github
  ptw generate --website github --account personal
  ptw generate --format chars --length 24
  ptw generate --recipe default-v1
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ptw:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(helpText)
		return nil
	}

	if args[0] != "generate" && len(args) != 1 {
		return errors.New("unexpected arguments")
	}

	switch args[0] {
	case "help", "--help", "-h":
		fmt.Print(helpText)
		return nil

	case "version", "--version":
		fmt.Println("ptw", version)
		return nil

	case "algorithms":
		fmt.Println("argon2id     Memory-hard password derivation (recommended)")
		fmt.Println("hmac-sha256  Fast keyed hashing")
		fmt.Println("sha256       Fast ordinary hashing (compatibility only)")
		return nil

	case "recipes":
		for _, name := range []string{
			"default-v1",
			"chars-v1",
			"hmac-v1",
			"sha256-v1",
		} {
			r, err := ptw.NamedRecipe(name)
			if err != nil {
				return err
			}

			fmt.Printf("%-14s %s\n", name, r.String())
		}

		return nil

	case "test":
		if err := ptw.SelfTest(); err != nil {
			return err
		}

		fmt.Println("PTW implementation self-tests passed.")
		return nil

	case "generate":
		return generate(args[1:])

	default:
		return errors.New("unknown command; use ptw help")
	}
}

func generate(args []string) error {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)

	// Avoid reflecting arbitrary command-line arguments into errors.
	fs.SetOutput(io.Discard)

	var website, account, context string
	var recipeName string

	var stdin, describe bool

	r := ptw.DefaultRecipe()

	fs.StringVar(&website, "website", "", "")
	fs.StringVar(&account, "account", "", "")
	fs.StringVar(&context, "context", "", "")

	fs.StringVar(&recipeName, "recipe", "", "")
	fs.StringVar(&r.Algorithm, "algorithm", r.Algorithm, "")

	fs.IntVar(&r.Memory, "memory", r.Memory, "")
	fs.IntVar(&r.Iterations, "iterations", r.Iterations, "")
	fs.IntVar(&r.Parallelism, "parallelism", r.Parallelism, "")
	fs.IntVar(&r.Bytes, "bytes", r.Bytes, "")

	fs.StringVar(&r.Format, "format", r.Format, "")
	fs.IntVar(&r.Length, "length", r.Length, "")
	fs.StringVar(&r.Classes, "classes", "", "")

	fs.BoolVar(&stdin, "stdin", false, "")
	fs.BoolVar(&describe, "describe", false, "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Print(helpText)
			return nil
		}

		return errors.New("invalid options; use ptw help")
	}

	if fs.NArg() != 0 {
		return errors.New(
			"positional arguments are not accepted",
		)
	}

	set := make(map[string]bool)

	fs.Visit(func(f *flag.Flag) {
		set[f.Name] = true
	})

	if set["recipe"] {
		for _, option := range []string{
			"algorithm",
			"memory",
			"iterations",
			"parallelism",
			"bytes",
			"format",
			"length",
			"classes",
		} {
			if set[option] {
				return errors.New(
					"explicit recipes cannot be modified; select a new recipe",
				)
			}
		}

		var err error

		r, err = ptw.ParseRecipe(recipeName)
		if err != nil {
			return err
		}

	} else {
		if r.Algorithm != ptw.Argon2id {
			if set["memory"] ||
				set["iterations"] ||
				set["parallelism"] ||
				set["bytes"] {
				return errors.New(
					"Argon2 options require argon2id",
				)
			}

			r.Memory = 0
			r.Iterations = 0
			r.Parallelism = 0
			r.Bytes = 32
		}

		if set["classes"] && r.Format != ptw.Chars {
			return errors.New(
				"--classes requires --format chars",
			)
		}

		if r.Format == ptw.Chars {
			if !set["classes"] {
				r.Classes = ptw.DefaultClasses
			}

			classes, err := ptw.CanonicalClasses(r.Classes)
			if err != nil {
				return err
			}

			r.Classes = classes
		}

		if !set["length"] {
			r.Length = r.FullLength()
		}
	}

	if err := r.Validate(); err != nil {
		return err
	}

	if describe {
		fmt.Println(r.String())
		return nil
	}

	if r.Algorithm != ptw.Argon2id {
		fmt.Fprintln(
			os.Stderr,
			"Warning: fast hashing provides limited protection against offline guessing.",
		)
	}

	if r.Algorithm == ptw.Argon2id &&
		(r.Memory < 65536 || r.Iterations < 3) {
		fmt.Fprintln(
			os.Stderr,
			"Warning: selected Argon2 cost is below the default.",
		)
	}

	if r.Length < 16 || (r.Format == ptw.Hex && r.Length < 24) {
		fmt.Fprintln(
			os.Stderr,
			"Warning: the selected password length limits output strength.",
		)
	}

	password, secret, err := readCredentials(stdin)
	if err != nil {
		return err
	}

	defer clear(password)
	defer clear(secret)

	in := ptw.Inputs{
		Password: password,
		Secret:   secret,
		Website:  []byte(website),
		Account:  []byte(account),
		Context:  []byte(context),
	}

	result, err := ptw.Generate(in, r)
	if err != nil {
		return err
	}

	defer clear(result)

	if _, err := os.Stdout.Write(result); err != nil {
		return errors.New("could not write output")
	}

	if _, err := os.Stdout.Write([]byte{'\n'}); err != nil {
		return errors.New("could not write output")
	}

	return nil
}
