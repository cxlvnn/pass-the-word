package ptw

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func testInputs() Inputs {
	return Inputs{
		Password: []byte("public test password"),
		Secret:   []byte("public test secret"),
		Website:  []byte("example.test"),
		Account:  []byte("personal"),
		Context:  []byte("revision-1"),
	}
}

func testingRecipe() Recipe {
	r := DefaultRecipe()

	// Reduced cost only for unit tests.
	r.Memory = 8192
	r.Iterations = 1

	return r
}

func mustGenerate(
	t *testing.T,
	in Inputs,
	r Recipe,
) []byte {
	t.Helper()

	out, err := Generate(in, r)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

func TestSelfTest(t *testing.T) {
	if err := SelfTest(); err != nil {
		t.Fatal(err)
	}
}

func TestEncoding(t *testing.T) {
	got := frame([]byte("ab"), []byte("c"))

	if hex.EncodeToString(got) != "0000000261620000000163" {
		t.Fatal("unexpected frame encoding")
	}
}

func TestComponentBoundaries(t *testing.T) {
	a := frame([]byte("ab"), []byte("c"))
	b := frame([]byte("a"), []byte("bc"))

	if bytes.Equal(a, b) {
		t.Fatal("ambiguous component encoding")
	}
}

func TestDeterminism(t *testing.T) {
	in := testInputs()

	for _, name := range []string{
		"default-v1",
		"hmac-v1",
		"sha256-v1",
		"chars-v1",
	} {
		t.Run(name, func(t *testing.T) {
			r, err := NamedRecipe(name)
			if err != nil {
				t.Fatal(err)
			}

			if r.Algorithm == Argon2id {
				r.Memory = 8192
				r.Iterations = 1
			}

			first := mustGenerate(t, in, r)
			second := mustGenerate(t, in, r)

			if !bytes.Equal(first, second) {
				t.Fatal("non-deterministic output")
			}
		})
	}
}

func TestEveryInputParticipates(t *testing.T) {
	r := testingRecipe()
	in := testInputs()

	baseline := mustGenerate(t, in, r)

	changes := []func(*Inputs){
		func(i *Inputs) {
			i.Password = []byte("another password")
		},
		func(i *Inputs) {
			i.Secret = []byte("another secret")
		},
		func(i *Inputs) {
			i.Website = []byte("another.test")
		},
		func(i *Inputs) {
			i.Account = []byte("work")
		},
		func(i *Inputs) {
			i.Context = []byte("revision-2")
		},
	}

	for index, change := range changes {
		changed := in

		change(&changed)

		result := mustGenerate(t, changed, r)

		if bytes.Equal(result, baseline) {
			t.Fatalf("input change %d had no effect", index)
		}
	}
}

func TestOptionalInputs(t *testing.T) {
	r, err := NamedRecipe("hmac-v1")
	if err != nil {
		t.Fatal(err)
	}

	seen := make(map[string]bool)

	for mask := 0; mask < 8; mask++ {
		in := Inputs{
			Password: []byte("test"),
			Secret:   []byte("key"),
		}

		if mask&1 != 0 {
			in.Website = []byte("example")
		}

		if mask&2 != 0 {
			in.Account = []byte("personal")
		}

		if mask&4 != 0 {
			in.Context = []byte("extra")
		}

		out := mustGenerate(t, in, r)

		if seen[string(out)] {
			t.Fatal("unexpected duplicate optional-context output")
		}

		seen[string(out)] = true
	}
}

func TestNoUnicodeNormalization(t *testing.T) {
	r, _ := NamedRecipe("sha256-v1")

	a := testInputs()
	b := testInputs()

	a.Password = []byte("\u00e9")
	b.Password = []byte("e\u0301")

	first := mustGenerate(t, a, r)
	second := mustGenerate(t, b, r)

	if bytes.Equal(first, second) {
		t.Fatal("unexpected Unicode normalization")
	}
}

func TestWhitespacePreserved(t *testing.T) {
	r, _ := NamedRecipe("sha256-v1")

	a := testInputs()
	b := testInputs()

	a.Password = []byte("password")
	b.Password = []byte("password ")

	if bytes.Equal(
		mustGenerate(t, a, r),
		mustGenerate(t, b, r),
	) {
		t.Fatal("whitespace was not preserved")
	}
}

func TestCharacterPolicies(t *testing.T) {
	in := testInputs()

	for _, classes := range []string{
		"l",
		"u",
		"d",
		"s",
		"lu",
		"ld",
		"lud",
		"luds",
	} {
		t.Run(classes, func(t *testing.T) {
			r, _ := NamedRecipe("hmac-v1")

			r.Format = Chars
			r.Length = 24
			r.Classes = classes

			out := mustGenerate(t, in, r)

			if len(out) != 24 {
				t.Fatal("incorrect character length")
			}

			var allowed string

			for i := range classes {
				class := alphabetFor(classes[i])

				allowed += class

				if !strings.ContainsAny(string(out), class) {
					t.Fatal("missing required character class")
				}
			}

			for _, b := range out {
				if !strings.ContainsRune(allowed, rune(b)) {
					t.Fatal("unexpected character")
				}
			}
		})
	}
}

func TestFormattingPolicyBinding(t *testing.T) {
	r, _ := NamedRecipe("hmac-v1")
	in := testInputs()

	full := mustGenerate(t, in, r)

	r.Length = 20

	short := mustGenerate(t, in, r)

	if bytes.Equal(full[:20], short) {
		t.Fatal("short output must use a distinct formatting policy")
	}
}

func TestClassCanonicalization(t *testing.T) {
	got, err := CanonicalClasses("sdulu")
	if err != nil {
		t.Fatal(err)
	}

	if got != "luds" {
		t.Fatal("incorrect canonical class ordering")
	}
}

func TestInvalidInputs(t *testing.T) {
	cases := []Inputs{
		{},
		{
			Password: []byte("a"),
		},
		{
			Secret: []byte("b"),
		},
		{
			Password: []byte{0xff},
			Secret:   []byte("b"),
		},
		{
			Password: []byte("a\nb"),
			Secret:   []byte("c"),
		},
		{
			Password: []byte("a"),
			Secret:   []byte{0},
		},
		{
			Password: bytes.Repeat(
				[]byte("a"),
				MaxInputBytes+1,
			),
			Secret: []byte("b"),
		},
	}

	for index, in := range cases {
		if in.Validate() == nil {
			t.Fatalf("invalid input %d accepted", index)
		}
	}
}

func TestInvalidRecipes(t *testing.T) {
	changes := []func(*Recipe){
		func(r *Recipe) { r.Memory = -1 },
		func(r *Recipe) { r.Memory = 999999999 },
		func(r *Recipe) { r.Iterations = 0 },
		func(r *Recipe) { r.Parallelism = 0 },
		func(r *Recipe) { r.Bytes = 1 },
		func(r *Recipe) { r.Length = 0 },
		func(r *Recipe) { r.Length = 1000 },
		func(r *Recipe) { r.Format = "unknown" },
		func(r *Recipe) { r.Algorithm = "unknown" },
		func(r *Recipe) { r.Classes = "luds" },
	}

	for index, change := range changes {
		r := DefaultRecipe()

		change(&r)

		if r.Validate() == nil {
			t.Fatalf("invalid recipe %d accepted", index)
		}
	}
}

func TestRecipeRoundTrip(t *testing.T) {
	for _, name := range []string{
		"default-v1",
		"chars-v1",
		"hmac-v1",
		"sha256-v1",
	} {
		r, err := NamedRecipe(name)
		if err != nil {
			t.Fatal(err)
		}

		parsed, err := ParseRecipe(r.String())
		if err != nil {
			t.Fatal(err)
		}

		if parsed != r {
			t.Fatal("recipe round trip changed parameters")
		}
	}
}

func TestRejectUnknownRecipeVersion(t *testing.T) {
	_, err := ParseRecipe(
		"v2:argon2id:65536:3:1:32:base64url:43:-",
	)

	if err == nil {
		t.Fatal("unsupported recipe version accepted")
	}
}
