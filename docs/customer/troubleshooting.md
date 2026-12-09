# Troubleshooting

Start with `pqswitch check`. It prints the library version, the OpenSSL version it is using, and which algorithms are available. Include its output in any support request.

## `pqswitch check` says "Not ready"

pqswitch is running against an OpenSSL older than 3.5, or one built without the post-quantum algorithms.

- macOS: `brew upgrade openssl@3`, then reinstall pqswitch.
- Linux: your distribution's OpenSSL may be older. Install OpenSSL 3.5+ and rebuild with `-DOPENSSL_ROOT_DIR=/path/to/openssl`.
- Check which library is loaded: `otool -L $(command -v pqswitch)` (macOS) or `ldd $(command -v pqswitch)` (Linux).

## The build can't find OpenSSL, or finds the wrong one

Pass the location to CMake: `cmake -S . -B build -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"` on macOS, or the install prefix on Linux. Delete the `build` folder first if you already ran CMake once.

## Tests report "skipped"

The test found an OpenSSL older than 3.5 at run time (exit code 77). Fix as for "Not ready" above.

## `migrate needs a pq-switch licence`

`migrate` exits with code 3 when no valid licence is found. `pqswitch license status` says why:

- **no licence installed**: run `pqswitch license install FILE`. If you run `migrate` with `sudo`, install with `sudo ... --system` too, because root looks in `/etc/pqswitch/license`, not in your home folder.
- **licence has expired**: email us to renew. Already migrated keys keep working.
- **signature check failed**: the file was edited, or line breaks were changed by an email program. Save the original attachment again and reinstall it.

pqswitch looks for the licence in `$PQSWITCH_LICENSE`, then `~/.config/pqswitch/license`, then `/etc/pqswitch/license`.

## `scan` lists a key with size `?`

The key is encrypted or in the old PKCS#1 format, so its size can't be read without the password. pqswitch still lists it. To migrate it, decrypt a copy first (`openssl pkey -in app.key -out app-plain.key`) and run `migrate` on that folder.

## `migrate` prints `skip ... (already migrated)`

pqswitch never overwrites a file, so it skips any key whose replacement already exists. To start over, run `pqswitch rollback DIR`, then `migrate` again.

`skip ... (public key only ...)` means the folder holds someone else's RSA public key. pqswitch can't make a replacement for a key you don't own: ask its owner for their new post-quantum public key.

## `cannot create ...: File exists`

`keygen`, `seal`, `open` and `sign` won't overwrite an output file. Choose another name or remove the old file.

## `cannot open ...: Permission denied`

The keys are owned by another user (often root). Run the command with `sudo`, as the files' owner.

## `... is a public key; a private key is needed`

`open` and `sign` need the private key (`*.pq-kem.key`, `*.pq-mldsa.key`). `seal` and `verify` take the public key.

## `open failed: authentication failed` or `Signature INVALID`

- The wrong key was used, or the file was changed after it was sealed or signed.
- If `--aad` was given to `seal`, exactly the same text must be given to `open`.

## nginx or Apache still negotiates X25519, not X25519MLKEM768

- The server is linked against OpenSSL older than 3.5. Check with `nginx -V` or `httpd -V`.
- Your config sets its own group list without `X25519MLKEM768`. See step 2 of the [server guide](../server-guide.md).
- The client doesn't support it. Test with `openssl s_client` from OpenSSL 3.5+.
- Hybrid key exchange needs TLS 1.3.

## Still stuck?

Open a support request as described in [Getting help](support.md), with the output of `pqswitch check`, the exact command, and the full error message. Never send private keys.
