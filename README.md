# Pass the Word Manager (`ptw`)

> **Remember the ingredients, let the computer generate the password.**

`ptw` is a lightweight, deterministic password-generation CLI written in Go.

It is **not** a password manager. There is no vault, no database, no account,
no server, no sync, and nothing is ever stored. Instead, `ptw` turns two
things you can remember into a strong, reproducible password — anywhere,
on any machine, with or without this application.

```
memorable password ─┐
secret key ─────────┤
website (optional) ─┼──►  recipe (algorithm + parameters)  ──►  password
account (optional) ─┤
context (optional) ─┘
```

Same inputs + same recipe = same password. Every time. On every platform.

**Status:** v0.1.0 reference implementation. See [Status and disclaimer](#status-and-disclaimer).

---

## Table of contents

- [What it is / what it is not](#what-it-is--what-it-is-not)
- [Install](#install)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Commands](#commands)
- [Generation options](#generation-options)
- [Recipes](#recipes)
- [Output formats](#output-formats)
- [Algorithms](#algorithms)
- [Determinism and portability](#determinism-and-portability)
- [Security notes](#security-notes)
- [Testing](#testing)
- [Building and cross-compiling](#building-and-cross-compiling)
- [Project structure](#project-structure)
- [FAQ](#faq)
- [Status and disclaimer](#status-and-disclaimer)

---

## What it is / what it is not

| `ptw` **does** | `ptw` **does not** |
|---|---|
| Generate strong, deterministic passwords | Store passwords or credentials |
| Work offline, forever, anywhere | Require a server, account, or sync |
| Derive everything from what you remember | Depend on a local database or config file |
| Bind output formatting into the derivation | Naively truncate hash output |
| Ship a precise, portable derivation spec | Lock you into this application |
| Pipe-friendly, Unix-style CLI | Interactive GUI, clipboard daemon, tray app |

The only things you must remember:

1. Your **memorable password** (a passphrase, e.g. `the chicken ate the chicken`)
2. Your **secret key** (a personal secret, e.g. `boots`)

Everything else is optional context, and the recipe is a short, non-secret
descriptor you can write down anywhere.

---

## Install

Requires [Go](https://go.dev) 1.26 or newer.

```bash
git clone https://github.com/cxlvnn/pass-the-word
cd pass-the-word-manager

go mod download
go build -trimpath -o ptw ./cmd/ptw
```

Install to a directory on your `PATH`:

```bash
mkdir -p "$HOME/.local/bin"
install -m 755 ptw "$HOME/.local/bin/ptw"
```

Or:

```bash
go install ./cmd/ptw
```

Check the name is free on your system first:

```bash
command -v ptw
```

> The module path in `go.mod` is a placeholder (`example.com/ptw`) — replace
> it with your real repository path before publishing.

Windows:

```powershell
go build -trimpath -o ptw.exe .\cmd\ptw
.\ptw.exe generate --website github
```

---

## Quick start

```bash
ptw generate
```

```text
Memorable password:
Secret key:
```

Both prompts are hidden as you type. Nothing is echoed, logged, or saved.

For a service-specific password:

```bash
ptw generate --website github
ptw generate --website github --account personal
```

Your password is printed to stdout, and nothing else.

---

## Usage

### Basic generation

```bash
ptw generate
```

### With context

```bash
ptw generate --website github.com --account personal
```

Different context → completely different password, same two secrets.

### Website password rules

```bash
# max 20 chars, all classes required
ptw generate --website example.com --format chars --length 20

# special characters not allowed
ptw generate --website example.com --format chars --classes lud --length 24

# hexadecimal output
ptw generate --website example.com --format hex
```

### Rotating a password

```bash
ptw generate --website github.com --account personal --context revision-2
```

You must remember the revision label — it's non-secret, so it's fine to
write it down.

### Higher Argon2 cost

```bash
ptw generate --website github.com --memory 131072 --iterations 4
```

### Record the exact recipe (no credentials needed)

```bash
ptw generate --format chars --length 32 --describe
```

```text
v1:argon2id:65536:3:1:32:chars:32:luds
```

Write that down. It's non-sensitive and fully describes the derivation.

### Non-interactive use

```bash
trusted-secret-source | ptw generate --stdin --website github
```

`--stdin` reads **exactly two lines** — the memorable password, then the
secret key — and requires EOF after them. Never put secrets in shell
commands, arguments, or environment variables.

### Copy to clipboard (no built-in support, by design)

```bash
ptw generate --website github | wl-copy --trim-newline      # Wayland
ptw generate --website github | tr -d '\n' | pbcopy         # macOS
```

```powershell
ptw generate --website github | Set-Clipboard               # Windows
```

Caveat: these do not auto-clear, and clipboard managers / sync tools may
retain the value. See [Security notes](#security-notes).

---

## Commands

| Command | Purpose |
|---|---|
| `ptw generate` | Generate a password (prompts for the two secrets) |
| `ptw algorithms` | List supported derivation algorithms |
| `ptw recipes` | List named recipes and their descriptors |
| `ptw test` | Run known-answer self-tests against public vectors |
| `ptw version` | Print the version |
| `ptw help` | Print usage |

Only the password goes to stdout. Prompts and warnings go to stderr, so
`ptw generate | wl-copy` copies exactly the password.

---

## Generation options

| Option | Description | Default |
|---|---|---|
| `--website` | Website / service identifier | *(empty)* |
| `--account` | Account identifier | *(empty)* |
| `--context` | Additional context (e.g. `revision-2`) | *(empty)* |
| `--recipe` | Named recipe or canonical descriptor | `default-v1` behavior |
| `--algorithm` | `argon2id`, `hmac-sha256`, `sha256` | `argon2id` |
| `--memory` | Argon2 memory in KiB | `65536` (64 MiB) |
| `--iterations` | Argon2 iterations | `3` |
| `--parallelism` | Argon2 parallelism | `1` |
| `--bytes` | Derived key size in bytes | `32` |
| `--format` | `base64url`, `hex`, `chars` | `base64url` |
| `--length` | Password length in characters | full length for the format |
| `--classes` | Character classes: `l` `u` `d` `s` | `luds` (chars only) |
| `--stdin` | Read two credential lines from stdin | off |
| `--describe` | Print the recipe, don't generate | off |

Notes:

- Secrets are **never** accepted as command-line options — no `--password`
  or `--key` flag exists, on purpose (shell history and process listings).
- An explicitly selected `--recipe` cannot be overridden by other options;
  pick a different recipe instead.

---

## Recipes

A **recipe** is an immutable, complete description of the derivation:
algorithm, parameters, input ordering, encoding, and formatting.

| Name | Algorithm | Format | Output |
|---|---|---|---|
| `default-v1` | Argon2id | Base64URL | 43 chars |
| `chars-v1` | Argon2id | Character classes | 24 chars, `luds` |
| `hmac-v1` | HMAC-SHA256 | Base64URL | 43 chars |
| `sha256-v1` | SHA-256 | Base64URL | 43 chars |

```bash
ptw generate --recipe default-v1
ptw generate --recipe chars-v1
ptw generate --recipe 'v1:argon2id:65536:3:1:32:chars:24:luds'
```

Canonical descriptor form:

```text
v1:ALGORITHM:MEMORY:ITERATIONS:PARALLELISM:BYTES:FORMAT:LENGTH:CLASSES
```

Examples:

```text
v1:argon2id:65536:3:1:32:base64url:43:-
v1:hmac-sha256:0:0:0:32:hex:64:-
```

**Recipes never change.** If you modify any parameter, that's a *new*
recipe — the old one still reproduces the old password. Never edit a
recipe in place; you'd lock yourself out of old passwords.

No configuration file is required. Defaults are documented in the
[specification](docs/specification-v1.md).

---

## Output formats

| Format | Alphabet | Default length | Notes |
|---|---|---|---|
| `base64url` | URL-safe Base64, unpadded | 43 chars | Default. ~6 bits per char. |
| `hex` | `0-9a-f` | 64 chars | 4 bits per char — use longer lengths. |
| `chars` | user-selected classes | 24 chars | Meets per-site character rules. |

Character classes:

| Class | Characters |
|---|---|
| `l` | `a-z` |
| `u` | `A-Z` |
| `d` | `0-9` |
| `s` | `!@#$%^&*()-_=+[]{}:,.?` |

`chars` output is generated with rejection sampling — no modulo bias, and
every selected class is guaranteed to appear at least once.

Shortened outputs are **not** simple truncation: the requested length and
format are cryptographically bound into the derivation, so a 20-char
password and a 43-char password from the same inputs are independently
derived, not prefixes of each other.

---

## Algorithms

| Algorithm | Type | Recommended? |
|---|---|---|
| `argon2id` | Memory-hard password-based key derivation | ✅ **Default** |
| `hmac-sha256` | Keyed hashing | Fast; weak against guessing of human-chosen secrets |
| `sha256` | Ordinary hashing | ⚠️ Compatibility / experimentation only |

Argon2id is the default because ordinary hashes are *too fast*: if an
attacker obtains a generated password and knows the recipe, they can test
guesses of your ingredients offline. Argon2id makes each guess expensive.

The CLI prints explicit warnings when you select a fast algorithm or a
below-default cost.

---

## Determinism and portability

The output depends **only** on:

- your inputs (exact bytes — no trimming, no case folding, no Unicode
  normalization),
- the recipe (algorithm, parameters, ordering, encoding, formatting).

It never depends on: random salts, the machine, the OS, the time, stored
state, network access, or which implementation you run.

The normative, language-independent derivation specification lives in
[`docs/specification-v1.md`](docs/specification-v1.md). It defines input
validation, unambiguous length-prefixed framing, domain separation, the
deterministic Argon2id salt construction, and formatting — in enough detail
to reimplement from scratch.

An independent Python reference implementation is included:

```bash
python3 -m pip install argon2-cffi
python3 interop/reference.py          # print reference vectors
python3 interop/reference.py ./ptw    # cross-check against the Go binary
```

Losing your computer, your `ptw` install, and this repository is fine —
any spec-compatible implementation (Python, Rust, JavaScript, mobile…)
reproduces your passwords from the spec plus your two secrets.

---

## Security notes

Honest limitations, read before relying on `ptw`:

- **Your entropy comes from your two secrets.** `the chicken ate the
  chicken` + `boots` is guessable. Argon2id raises the cost of guessing;
  it does not create entropy. Prefer independently chosen, high-entropy
  passphrases.
- **A leaked generated password can enable offline guessing** of the
  ingredients if the recipe and context are known. This is why Argon2id
  is the default. Use it.
- **Use context.** Without `--website`, the same two secrets produce the
  same password *everywhere*.
- **Context flags are not secret.** They can appear in shell history and
  process listings. Don't put sensitive personal data in them.
- **Exact bytes matter.** `google`, `Google`, and `google.com` are three
  different inputs. `ptw` never silently reinterprets them.
- **The password goes to stdout** so it stays pipeable. It may persist in
  terminal scrollback, session recordings, or remote terminal buffers.
  Trust your environment.
- **No guaranteed memory zeroization.** Go cannot promise that. Buffers
  are cleared best-effort, but copies may exist in runtime memory, swap,
  or core dumps.
- **Clipboard clearing is unreliable everywhere.** Clipboard managers,
  sync services, and remote desktops retain history. That's why clipboard
  support is left to pipes, not baked into the tool.

Full discussion: [`docs/security.md`](docs/security.md).

---

## Testing

```bash
go test ./...          # unit tests
go test -race ./...    # race detection
go vet ./...           # static checks
ptw test               # known-answer self-tests (public vectors)
make interop           # cross-check Go vs. Python reference
```

Published, non-sensitive test vector (spec `v1`, standard HMAC-SHA256):

| Field | Value |
|---|---|
| Memorable password | `The quick brown fox jumps over the lazy dog` |
| Secret key | `key` |
| Recipe | `v1:hmac-sha256:0:0:0:32:hex:64:-` |

```text
f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8
```

Independent implementations should reproduce this exactly. Never use real
credentials in test vectors.

---

## Building and cross-compiling

```bash
make              # vet + test + build
make build        # build ./ptw
make test         # go test ./...
make interop      # build + run Python cross-check
make install      # go install ./cmd/ptw
```

Cross-compile (static, no runtime dependencies):

```bash
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -o dist/ptw-linux-amd64       ./cmd/ptw
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -o dist/ptw-linux-arm64       ./cmd/ptw
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -o dist/ptw-darwin-arm64       ./cmd/ptw
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o dist/ptw-windows-amd64.exe ./cmd/ptw
```

---

## Project structure

```text
pass-the-word-manager/
├── go.mod
├── Makefile
├── README.md                 ← you are here
├── cmd/ptw/                  # CLI: parsing, hidden input, output
│   ├── main.go
│   └── input.go
├── internal/ptw/             # the actual implementation
│   ├── recipe.go             # recipe model, validation, descriptors
│   ├── encoding.go           # input validation, framing
│   ├── derive.go             # Argon2id / HMAC / SHA-256 derivation
│   ├── format.go             # base64url / hex / character formatting
│   ├── selftest.go           # ptw test vectors
│   └── ptw_test.go           # unit tests
├── docs/
│   ├── specification-v1.md   # the normative spec — the real product
│   └── security.md
└── interop/
    └── reference.py          # independent Python implementation
```

---

## FAQ

**Is this a password manager?**
No. Despite the name, nothing is stored, ever. It's a generator.

**What if I forget my memorable password or secret key?**
Nothing can recover them. That's the entire design. There is no reset,
no hints, no backup — that's what "no storage" means.

**Is the salt random?**
No. A deterministic salt is derived from the context via a documented,
framed SHA-256 construction. Random salts would break reproducibility.
Trade-offs are discussed in the spec.

**Why no clipboard support?**
Pipes already do it (`| wl-copy`, `| pbcopy`, `| Set-Clipboard`) without
adding platform-specific behavior to a cryptographic tool. Clipboard
clearing can't be guaranteed on any OS.

**Can I use this on another computer / phone / browser?**
Yes — use any implementation that matches spec v1. The Python reference
in `interop/` proves the spec is independently implementable.

**Can I get my password back without this app?**
Yes. You need: your two secrets, the recipe (non-secret, e.g.
`v1:argon2id:65536:3:1:32:base64url:43:-`), and any optional context you
used. Reimplement from the spec or use a compatible implementation.

**Why `ptw`?**
**P**ass **T**he **W**ord manager. Short and memorable. Check for name
collisions before packaging.

---

## Status and disclaimer

`ptw` is currently a **v0.1.0 reference implementation** of the PTW v1
specification. It has not been independently audited.

Before relying on it as your primary credential generator:

- run the full test suite and the Python interoperability check,
- freeze the complete public test vectors in `ptw test`,
- get an independent review of the spec and implementation.

The specification is the product; this binary is just one implementation
of it. Disposable software around a permanent, portable spec.

---
