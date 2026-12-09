# Frequently asked questions

### Why move away from RSA now?

A large enough quantum computer would break RSA. Traffic recorded today can be decrypted later ("harvest now, decrypt later"), so key exchange is the first thing to protect. NIST published the replacement standards in 2024: ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).

### Does pq-switch implement its own cryptography?

No. All algorithms come from OpenSSL 3.5 or later. pq-switch finds where RSA is used, creates the right replacement keys, and gives you simple calls that combine OpenSSL's algorithms correctly (hybrid ML-KEM + X25519, HKDF-SHA256, AES-256-GCM).

### What does "hybrid" mean, and why use it?

The key exchange combines a post-quantum algorithm (ML-KEM-768) with a classical one (X25519). An attacker has to break both. If a weakness is ever found in the newer algorithm, you are still as safe as you are today.

### Will this break my existing clients?

It is designed not to. RSA files are never changed, the generated OpenSSL settings keep RSA as a fallback, and TLS clients that don't support hybrid key exchange fall back to X25519 on their own. Use `--dry-run` first and `pqswitch rollback` to undo.

### Can I get a public (browser-trusted) ML-DSA certificate?

Not yet: public certificate authorities don't issue ML-DSA certificates. Hybrid key exchange works with your existing RSA certificate today. ML-DSA certificates are useful now for internal services, devices and partners that trust your own CA.

### Which platforms are supported?

macOS and Linux with OpenSSL 3.5 or later. Windows is not supported yet.

### What about OpenSSL 3.0 to 3.4?

They don't include the post-quantum algorithms. Upgrade to 3.5 (a long-term support release) or later.

### What about LMS signatures?

OpenSSL can only verify LMS signatures. Signing with LMS needs careful state tracking and usually an HSM, so pq-switch uses SLH-DSA for long-lived signatures instead.

### Are the new keys bigger?

Yes. An ML-DSA-65 signature is about 3.3 KB and a public key about 2 KB, compared with 256 bytes for RSA-2048. Hybrid key exchange adds about 1 KB to the TLS handshake. Most systems handle this without change; check any fixed-size buffers or database columns that store keys or signatures.

### Where do I get help?

See [Getting help and support plans](support.md).
