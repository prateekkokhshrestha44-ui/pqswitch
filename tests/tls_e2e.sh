#!/bin/sh
# TLS end-to-end check for a switched server, using openssl s_server as the
# server. Exercises the steps in docs/server-guide.md:
#   RSA key + certificate -> pqswitch migrate -> CA signs the ML-DSA request
#   -> server runs with the ML-DSA and the RSA certificate and openssl-pq.cnf
# and checks that:
#   - a current client gets hybrid X25519MLKEM768 and an ML-DSA signature
#   - a client that only knows RSA signatures still connects (RSA fallback)
#   - a client without the hybrid group still connects with X25519
# usage: tls_e2e.sh PQSWITCH [OPENSSL]. Exits 77 (skipped) without OpenSSL 3.5+.
set -u
PQS=$1
OPENSSL=${2:-openssl}
[ -x "$OPENSSL" ] || OPENSSL=openssl

if ! "$PQS" check >/dev/null 2>&1 || ! "$OPENSSL" list -kem-algorithms 2>/dev/null | grep -q X25519MLKEM768; then
    echo "SKIP: pqswitch and the openssl command both need OpenSSL 3.5 or later"
    exit 77
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/pqswitch-tls.XXXXXX")
SERVER_PID=
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
fail=0
ok()  { echo "ok    $1"; }
bad() { echo "FAIL  $1"; fail=1; }
q()   { "$OPENSSL" "$@" >/dev/null 2>&1; }

# 1. The server's existing RSA setup.
mkdir -p "$T/ssl"
q req -x509 -newkey rsa:2048 -nodes -keyout "$T/ssl/site.key" -out "$T/ssl/site.crt" \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" -days 1 || bad "make RSA cert"

# 2. An internal ML-DSA CA (public CAs do not issue ML-DSA certificates yet).
q req -x509 -newkey mldsa65 -nodes -keyout "$T/ca.key" -out "$T/ca.crt" \
    -subj "/CN=pq-switch test CA" -days 1 || bad "make ML-DSA CA"

# 3. Switch.
"$PQS" migrate "$T/ssl" >/dev/null || bad "pqswitch migrate"
printf 'subjectAltName=DNS:localhost\n' > "$T/san.ext"
q x509 -req -in "$T/ssl/site.pq.csr" -CA "$T/ca.crt" -CAkey "$T/ca.key" \
    -CAcreateserial -days 1 -extfile "$T/san.ext" -out "$T/ssl/site.pq.crt" \
    && ok "CA signs the ML-DSA certificate request" || bad "CA signs the ML-DSA certificate request"
cat "$T/ca.crt" "$T/ssl/site.crt" > "$T/trust.pem"

# 4. Server: ML-DSA certificate first, RSA certificate as the fallback,
#    with the TLS settings pqswitch wrote.
port=$(( 20000 + $$ % 20000 ))
OPENSSL_CONF="$T/ssl/openssl-pq.cnf" "$OPENSSL" s_server -accept "127.0.0.1:$port" -quiet \
    -cert "$T/ssl/site.pq.crt" -key "$T/ssl/site.pq-mldsa.key" \
    -dcert "$T/ssl/site.crt" -dkey "$T/ssl/site.key" -www >"$T/server.log" 2>&1 &
SERVER_PID=$!
i=0
while ! q s_client -connect "127.0.0.1:$port" -CAfile "$T/trust.pem" </dev/null; do
    i=$((i + 1))
    if [ $i -gt 50 ] || ! kill -0 "$SERVER_PID" 2>/dev/null; then
        cat "$T/server.log"; bad "server starts"; exit 1
    fi
    sleep 0.1
done
ok "server starts with the ML-DSA and RSA certificates"

client() {
    "$OPENSSL" s_client -connect "127.0.0.1:$port" -CAfile "$T/trust.pem" \
        -verify_return_error "$@" </dev/null 2>&1
}
expect() { # name, pattern, output
    if printf '%s\n' "$3" | grep -qE "$2"; then ok "$1"; else bad "$1"; printf '%s\n' "$3" | grep -iE 'group|signature type|verify return|temp key|error' | sed 's/^/      /'; fi
}

out=$(client -tls1_3)
expect "default client: hybrid X25519MLKEM768 key exchange" "Negotiated TLS1.3 group: X25519MLKEM768" "$out"
expect "default client: ML-DSA server signature"            "Peer signature type: mldsa65" "$out"
expect "default client: certificate chain verifies"         "Verify return code: 0 \\(ok\\)" "$out"

out=$(client -tls1_3 -sigalgs "rsa_pss_rsae_sha256:rsa_pkcs1_sha256")
expect "RSA-only client: falls back to the RSA certificate" "Peer signature type: (rsa_pss_rsae_sha256|RSA-PSS)" "$out"
expect "RSA-only client: chain verifies"                    "Verify return code: 0 \\(ok\\)" "$out"

out=$(client -tls1_3 -groups X25519)
expect "client without the hybrid group: uses X25519"       "(group|Temp Key): X25519($|,)" "$out"

[ $fail -eq 0 ] && echo "all TLS checks passed"
exit $fail
