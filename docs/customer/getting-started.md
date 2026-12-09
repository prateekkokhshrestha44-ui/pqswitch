# Getting started with pq-switch

pq-switch moves systems that use RSA today onto post-quantum cryptography without rewriting them. It gives you:

- the `pqswitch` command, which finds RSA keys and certificates, writes post-quantum replacements next to them, and can undo everything it wrote;
- `libpqswitch`, a C library with drop-in replacements for RSA-OAEP encryption and RSA signatures.

| RSA use | What pq-switch replaces it with |
|---|---|
| Key exchange and encryption | Hybrid ML-KEM-768 + X25519 (`X25519MLKEM768`) |
| General signatures | ML-DSA-65 |
| Long-lived signatures (firmware, root keys) | SLH-DSA-SHA2-128s |

Your RSA files are never changed or deleted.

## 1. Requirements

- **OpenSSL 3.5 or later.** This is where ML-KEM, ML-DSA and SLH-DSA became part of OpenSSL. Older versions are not supported.
- macOS (Homebrew) or Linux.
- To build from source: CMake 3.16+ and a C compiler.

## 2. Install

### macOS with Homebrew

From a checkout of the [public repository](https://github.com/prateekkokhshrestha44-ui/pqswitch):

```sh
git clone https://github.com/prateekkokhshrestha44-ui/pqswitch.git
cd pqswitch
scripts/brew-install-local.sh          # builds, installs and runs a self-test
```

To uninstall: `scripts/brew-install-local.sh remove`.

### Linux, or building from source

```sh
# Debian/Ubuntu: sudo apt install build-essential cmake libssl-dev   (needs OpenSSL 3.5+)
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
sudo cmake --install build
```

If OpenSSL 3.5 is installed somewhere other than the system default, point CMake at it, for example `-DOPENSSL_ROOT_DIR=/opt/openssl-3.5` or on macOS `-DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"`.

## 3. Check that you are ready

```sh
pqswitch check
```

You should see every algorithm listed as `available` (LMS may show `missing`; it is optional) and the last line `Ready.` If it says `Not ready`, see [Troubleshooting](troubleshooting.md#pqswitch-check-says-not-ready).

## 4. Install your licence

`migrate` needs a licence; everything else in this guide works without one. Install the licence file we email you after payment:

```sh
pqswitch license install pqswitch-license-INV-2026-001.txt
sudo pqswitch license install pqswitch-license-INV-2026-001.txt --system   # if you run migrate with sudo
pqswitch license status
```

See [support plans](support.md) for how to get one.

## 5. Switch a folder of keys

Always look first, then do a dry run, then switch:

```sh
pqswitch scan /etc/myapp                 # list RSA private keys, public keys and certificates
pqswitch migrate /etc/myapp --dry-run    # show what would be written
pqswitch migrate /etc/myapp              # write the post-quantum replacements
```

For each RSA private key `app.key`, `migrate` writes:

| File | What it is |
|---|---|
| `app.pq-mldsa.key` | ML-DSA-65 signing key (use `--sig slh-dsa` for SLH-DSA) |
| `app.pq-kem.key`, `app.pq-kem.pub` | hybrid X25519MLKEM768 key pair, for anything that encrypted with RSA |

For each RSA certificate it also writes `*.pq.csr`, a certificate request with the same subject, to send to your certificate authority. In the folder it writes `openssl-pq.cnf`, OpenSSL settings that turn on hybrid key exchange and ML-DSA signatures with RSA kept as a fallback.

New private keys are created with permission 600 and never overwrite an existing file.

### Undo

```sh
pqswitch rollback /etc/myapp             # removes everything migrate wrote, nothing else
```

## 6. Switch a web server (nginx, Apache)

Follow the [server guide](../server-guide.md). In short: turn on hybrid key exchange first (works with your current RSA certificate), then add an ML-DSA certificate alongside the RSA one.

## 7. Use the new keys directly

```sh
# Encryption (replaces RSA-OAEP)
pqswitch keygen kem -o kem.key --pub kem.pub
pqswitch seal -k kem.pub -i secret.txt -o secret.sealed
pqswitch open -k kem.key -i secret.sealed -o secret.txt

# Signatures (replaces RSA signatures)
pqswitch keygen ml-dsa -o sig.key --pub sig.pub      # or: keygen slh-dsa
pqswitch sign   -k sig.key -i release.tar.gz -o release.sig
pqswitch verify -k sig.pub -i release.tar.gz -s release.sig
```

`seal` and `open` accept `--aad TEXT` to bind extra context (for example a file name) to the ciphertext; the same text must be given to both.

## 8. Use the C library

Include `pqswitch.h` and link with `-lpqswitch -lcrypto`.

| Instead of | Call |
|---|---|
| `EVP_PKEY_encrypt` with RSA-OAEP | `pqs_seal` |
| `EVP_PKEY_decrypt` with RSA-OAEP | `pqs_open` |
| `EVP_DigestSign` with RSA | `pqs_sign` |
| `EVP_DigestVerify` with RSA | `pqs_verify` |

See the comments in `include/pqswitch.h` for each function's arguments and error codes, and `pqs_strerror()` to turn an error code into a message.

## Next

- [FAQ](faq.md)
- [Troubleshooting](troubleshooting.md)
- [Getting help and support plans](support.md)
