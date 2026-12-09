# OpenSSL target: design note

Status: draft, 8 December 2026

## What OpenSSL already does

OpenSSL 3.5 (April 2025) added native ML-KEM, ML-DSA and SLH-DSA, and its TLS default key shares are now `X25519MLKEM768` and `X25519`. OpenSSL 4.0 (April 2026) removed the engine API, so any extension has to be a provider or sit on top of the EVP API. LMS is verify-only in OpenSSL and has to be enabled at build time with `enable-lms`.

The open-quantum-safe `oqs-provider` turns off its own ML-KEM and ML-DSA when it loads on OpenSSL 3.5 or later, because OpenSSL ships them natively.

This means pq-switch does not need its own implementations of the algorithms. The work is in the switch itself: finding where RSA is used, replacing the keys, and giving code that calls RSA encryption a drop-in hybrid replacement.

## Scope for the OpenSSL version

1. **`pqswitch` command.** One command that:
   - checks that the installed OpenSSL is 3.5 or later and lists the PQ algorithms it offers;
   - scans a directory or config for RSA private keys, certificates and CSRs;
   - generates the replacement key for each one, by use (table below);
   - writes an OpenSSL config fragment that prefers hybrid TLS groups and PQ signature algorithms, with RSA kept as a fallback during the transition;
   - records everything it changed so `pqswitch rollback` can undo it.
2. **`libpqswitch`, a C library on EVP.** For code that calls `RSA_public_encrypt` / `EVP_PKEY_encrypt` with RSA-OAEP to wrap a key, it offers the same seal/open call shape using hybrid ML-KEM-768 + X25519 key encapsulation and AES-256-GCM. It is HPKE-style, not raw RSA padding.
3. **Signing helpers.** Thin wrappers that pick ML-DSA-65 by default and SLH-DSA for long-lived signatures, through `EVP_DigestSign`.

## Algorithm mapping

| RSA use today | Replacement | OpenSSL name |
|---|---|---|
| TLS key exchange | Hybrid ML-KEM-768 + X25519 | `X25519MLKEM768` |
| RSA-OAEP key wrapping | Hybrid ML-KEM-768 + X25519 KEM, then AES-256-GCM | `X25519MLKEM768` / `ML-KEM-768` + `X25519` |
| TLS and code signatures | ML-DSA-65 | `ML-DSA-65` |
| Firmware, root CA, long-lived | SLH-DSA-SHA2-128s | `SLH-DSA-SHA2-128s` |
| LMS | Verify only in OpenSSL; signing needs an HSM or another library | `LMS` |

## Decisions so far

- Minimum OpenSSL version: 3.5 (an LTS release). No support for older versions through oqs-provider in the first release.
- Language: C with CMake for `libpqswitch`, so it links against libcrypto with no extra runtime.
- LMS signing is out of scope for the first release because it needs stateful key management.

## Open questions

- Whether the `pqswitch` command is written in C as well, or in a scripting language for the first version.
- How certificates are reissued: self-signed for testing, or CSRs sent to the user's CA.

## Sources

- OpenSSL 3.5 release notes: https://openssl-library.org/news/openssl-3.5-notes
- OpenSSL 4.0.0 release coverage: https://www.helpnetsecurity.com/2026/04/14/openssl-4-0-0-released/
- OpenSSL LMS signature docs: https://docs.openssl.org/3.6/man7/EVP_SIGNATURE-LMS/
- oqs-provider releases: https://github.com/open-quantum-safe/oqs-provider/releases
