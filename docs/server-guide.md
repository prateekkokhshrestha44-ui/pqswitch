# Switching an nginx or Apache server to post-quantum TLS

This guide takes a web server that uses an RSA key and certificate today and moves it to:

- **hybrid X25519MLKEM768 key exchange**, which protects recorded traffic against later decryption by a quantum computer, and
- **an ML-DSA-65 server certificate**, with the RSA certificate kept as a fallback for clients that don't support ML-DSA yet.

Do the key exchange step first. It works with your existing RSA certificate, needs no CA, and any client that doesn't support it falls back to X25519 on its own.

`tests/tls_e2e.sh` runs these steps against `openssl s_server` and checks the results. The nginx and Apache directives below come from their documentation and have not yet been tested in this project.

## 1. Check the OpenSSL your server uses

The server has to be linked against OpenSSL 3.5 or later. The `openssl` command on your PATH can be a different build from the one the server uses, so check the server itself:

```sh
nginx -V 2>&1 | grep -i openssl        # "built with OpenSSL 3.5.x"
httpd -V | grep -i openssl             # or: apachectl -V
pqswitch check                         # the OpenSSL pqswitch links against
```

Homebrew's `nginx` and `httpd` use `openssl@3`, which is 3.5 or later. On Linux, check your distribution's package. If the server is on OpenSSL 3.0 to 3.4, upgrade it before going further.

## 2. Turn on hybrid key exchange

With OpenSSL 3.5, nginx and Apache already offer X25519MLKEM768 first, **unless your config sets its own group list**. Look for `ssl_ecdh_curve` (nginx) or `SSLOpenSSLConfCmd Curves`/`Groups` (Apache). A list like `X25519:prime256v1` turns the hybrid group off.

nginx: remove `ssl_ecdh_curve`, or set

```nginx
ssl_protocols  TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
```

Apache (mod_ssl):

```apache
SSLProtocol             -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1
```

Reload the server, then check it from a machine with OpenSSL 3.5+:

```sh
openssl s_client -connect example.com:443 -tls1_3 </dev/null 2>/dev/null | grep "Negotiated TLS1.3 group"
# Negotiated TLS1.3 group: X25519MLKEM768
```

Hybrid key exchange needs TLS 1.3. TLS 1.2 clients keep working with the classical groups.

## 3. Create the post-quantum keys

```sh
sudo pqswitch scan /etc/nginx/ssl                # see what will be switched
sudo pqswitch migrate /etc/nginx/ssl --dry-run
sudo pqswitch migrate /etc/nginx/ssl
```

For a certificate `site.crt` with key `site.key`, this writes:

| File | What it is |
|---|---|
| `site.pq-mldsa.key` | new ML-DSA-65 private key (mode 600) |
| `site.pq.csr` | certificate request with the same subject, signed by the new key |
| `site.pq-kem.key`, `site.pq-kem.pub` | hybrid KEM key pair, for apps that used the RSA key for encryption (not used by TLS) |
| `openssl-pq.cnf` | OpenSSL TLS settings: hybrid groups and ML-DSA signatures with RSA fallback |

Nothing is changed in the RSA files. `pqswitch rollback /etc/nginx/ssl` removes everything `migrate` wrote.

## 4. Get the ML-DSA certificate signed

Public CAs don't issue ML-DSA certificates yet. Until they do, an ML-DSA certificate only helps clients that trust your own CA, such as internal services, devices and partners you control. Public browsers keep using the RSA certificate.

With an internal CA that has an ML-DSA key:

```sh
openssl x509 -req -in site.pq.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 365 -extfile <(printf 'subjectAltName=DNS:example.com\n') -out site.pq.crt
```

The CSR carries only the subject. Add the subjectAltName (and any other extensions your clients need) when you sign it, as shown above.

## 5. Serve both certificates

The server picks the certificate the client can verify: ML-DSA for clients that offer ML-DSA signatures, RSA for everyone else.

nginx:

```nginx
ssl_certificate     /etc/nginx/ssl/site.pq.crt;
ssl_certificate_key /etc/nginx/ssl/site.pq-mldsa.key;
ssl_certificate     /etc/nginx/ssl/site.crt;
ssl_certificate_key /etc/nginx/ssl/site.key;
```

Apache:

```apache
SSLCertificateFile    /etc/httpd/ssl/site.pq.crt
SSLCertificateKeyFile /etc/httpd/ssl/site.pq-mldsa.key
SSLCertificateFile    /etc/httpd/ssl/site.crt
SSLCertificateKeyFile /etc/httpd/ssl/site.key
```

Check with an OpenSSL 3.5+ client that trusts your CA:

```sh
openssl s_client -connect example.com:443 -tls1_3 -CAfile ca.crt </dev/null 2>/dev/null \
  | grep -E "Peer signature type|Negotiated TLS1.3 group|Verify return code"
# Peer signature type: mldsa65
# Negotiated TLS1.3 group: X25519MLKEM768
# Verify return code: 0 (ok)
```

and that an RSA-only client still connects:

```sh
openssl s_client -connect example.com:443 -tls1_3 -sigalgs rsa_pss_rsae_sha256 </dev/null 2>/dev/null \
  | grep "Peer signature type"
```

## 6. Undo

- Key exchange: put back your old `ssl_ecdh_curve` / `SSLOpenSSLConfCmd` line and reload.
- Certificates: remove the two ML-DSA lines and reload. Then run `pqswitch rollback DIR` to remove the generated files.

## Sources

- NGINX, Post-Quantum Cryptography support in NGINX: https://blog.nginx.org/blog/pqc-nginx
- Red Hat Enterprise Linux 10, Post-quantum cryptography algorithms in OpenSSL: https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/securing_networks/post-quantum-cryptography-algorithms-in-openssl
- OpenSSL 3.5 release notes: https://openssl-library.org/news/openssl-3.5-notes
