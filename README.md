# pq-switch

One-click switch from RSA keys to post-quantum algorithms, as an extension for popular RSA implementations.

## Goal

Let teams that rely on RSA today move to post-quantum cryptography without rewriting their applications. The extension plugs into existing RSA libraries and replaces RSA keys with:

| RSA use | Post-quantum replacement |
|---|---|
| Key exchange / encryption | Hybrid ML-KEM + X25519 |
| General-purpose signatures | ML-DSA |
| Long-lived signatures (firmware, roots of trust) | SLH-DSA or LMS |

## Status

First target: OpenSSL 3.5 and later (see `docs/openssl-design.md`). The core C library, `libpqswitch`, is in place:

- `pqs_seal` / `pqs_open` replace RSA-OAEP encryption with hybrid ML-KEM-768 + X25519 (`X25519MLKEM768`), HKDF-SHA256 and AES-256-GCM.
- `pqs_sign` / `pqs_verify` replace RSA signatures with ML-DSA-65, or SLH-DSA-SHA2-128s for long-lived signatures.
- Key generation, raw key import/export, and an armored text format for hybrid KEM keys (OpenSSL has no PEM encoding for them).

The `pqswitch` command does the one-click switch:

```sh
pqswitch check                      # is this OpenSSL ready (3.5+, ML-KEM, ML-DSA, SLH-DSA)?
pqswitch scan /etc/myapp            # list RSA private keys, public keys and certificates
pqswitch migrate /etc/myapp --dry-run
pqswitch migrate /etc/myapp         # write post-quantum replacements next to each RSA file
pqswitch rollback /etc/myapp        # remove everything migrate wrote
```

For each RSA private key, `migrate` writes an ML-DSA-65 signing key (`*.pq-mldsa.key`, or SLH-DSA with `--sig slh-dsa`) and a hybrid X25519MLKEM768 key pair (`*.pq-kem.key`, `*.pq-kem.pub`). For each RSA certificate it writes a new signing key and a certificate request with the same subject (`*.pq.csr`) to send to your CA. It also writes `openssl-pq.cnf`, which turns on hybrid TLS key exchange and ML-DSA signatures with RSA kept as a fallback. RSA files are never changed or deleted, new files never overwrite existing ones, and private keys are created with mode 600.

`migrate` (without `--dry-run`) needs a signed licence file, installed with `pqswitch license install FILE`; every other command is free. Builds without `license/vendor-pub.pem` skip the check. Issuing licences: [docs/vendor/licensing.md](docs/vendor/licensing.md).

`pqswitch keygen`, `seal`, `open`, `sign` and `verify` use the new keys directly. Run `pqswitch` with no arguments for the full usage.

## Install with Homebrew

Install from a checkout:

```sh
scripts/brew-install-local.sh          # builds the last commit, installs, runs brew test
scripts/brew-install-local.sh remove   # uninstall
```

`Formula/pqswitch.rb` is the formula. It gets a release `url` with the first tagged release.

## Documentation and support

- [Getting started](docs/customer/getting-started.md): install, check, switch, undo
- [FAQ](docs/customer/faq.md) and [Troubleshooting](docs/customer/troubleshooting.md)
- [Support plans and how to get help](docs/customer/support.md)

## Switching a web server

[docs/server-guide.md](docs/server-guide.md) walks through nginx and Apache: hybrid key exchange first, then an ML-DSA certificate with RSA kept as a fallback. `tests/tls_e2e.sh` checks the same steps against `openssl s_server`.

## Build and test

Needs CMake 3.16+ and OpenSSL 3.5 or later. On macOS with Homebrew:

```sh
brew install openssl@3 cmake
cmake -S . -B build -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
cmake --build build
ctest --test-dir build --output-on-failure
```

The test exits as skipped (code 77) if the OpenSSL it finds at run time is older than 3.5.

## Layout

- `include/pqswitch.h` public API
- `src/` library source and the `pqswitch` command
- `tests/` tests: library, CLI end to end, TLS end to end
- `Formula/`, `scripts/` Homebrew formula and local install script
- `docs/` design notes and decisions

## Background

Based on the feasibility and business study "One-Click RSA-to-Post-Quantum Switch". Running documentation is kept in the project's Google Doc.

## Licence

pq-switch is source-available under the [Business Source License 1.1](LICENSE). You can read, build, test and modify it, and use the library and every command in production, except that running `pqswitch migrate` (other than `--dry-run`) on production systems needs a commercial licence: see [support plans](docs/customer/support.md). Each version becomes Apache-2.0 four years after release (0.1.0 on 2030-12-09).
