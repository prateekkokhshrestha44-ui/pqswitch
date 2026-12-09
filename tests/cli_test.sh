#!/bin/sh
# End-to-end test of the pqswitch command.
# usage: cli_test.sh PQSWITCH [OPENSSL]
# Exits 77 (skipped) when the linked OpenSSL is older than 3.5.
set -u
PQS=$1
OPENSSL=${2:-openssl}
[ -x "$OPENSSL" ] || OPENSSL=openssl

if ! "$PQS" check >/dev/null 2>&1; then
    "$PQS" check
    echo "SKIP: OpenSSL 3.5 or later is needed"
    exit 77
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/pqswitch-test.XXXXXX")
trap 'rm -rf "$T"' EXIT
fail=0
ok()   { echo "ok    $1"; }
bad()  { echo "FAIL  $1"; fail=1; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# A small tree with RSA material, something unrelated, and a hidden folder.
mkdir -p "$T/site/certs" "$T/site/.git"
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$T/site/server.key" 2>/dev/null
"$OPENSSL" req -new -x509 -key "$T/site/server.key" -subj "/CN=test.example" -days 1 \
    -out "$T/site/certs/server.crt" 2>/dev/null
"$OPENSSL" pkey -in "$T/site/server.key" -pubout -out "$T/site/client.pub" 2>/dev/null
cp "$T/site/server.key" "$T/site/.git/hidden.key"
echo "not a key" > "$T/site/readme.txt"
sum_before=$(cat "$T/site/server.key" "$T/site/certs/server.crt" "$T/site/client.pub" | cksum)

out=$("$PQS" scan "$T/site")
echo "$out"
check "scan finds 3 RSA items"          'echo "$out" | grep -q "3 RSA item(s) found"'
check "scan skips hidden folders"        '! echo "$out" | grep -q hidden.key'

out=$("$PQS" migrate "$T/site" --dry-run)
check "dry run writes nothing"           '[ ! -e "$T/site/.pqswitch" ] && [ ! -e "$T/site/server.pq-mldsa.key" ]'

"$PQS" migrate "$T/site" || bad "migrate exits 0"
check "signing key written"              '[ -s "$T/site/server.pq-mldsa.key" ]'
check "hybrid KEM key pair written"      'grep -q "BEGIN PQSWITCH X25519MLKEM768 PRIVATE KEY" "$T/site/server.pq-kem.key" && grep -q "PUBLIC KEY" "$T/site/server.pq-kem.pub"'
check "private keys are mode 600"        '[ "$(ls -l "$T/site/server.pq-kem.key" | cut -c1-10)" = "-rw-------" ]'
check "CSR for the certificate"          '[ -s "$T/site/certs/server.pq.csr" ]'
check "CSR keeps the subject"            '"$OPENSSL" req -in "$T/site/certs/server.pq.csr" -noout -subject | grep -q test.example'
check "CSR signature verifies"           '"$OPENSSL" req -in "$T/site/certs/server.pq.csr" -noout -verify >/dev/null 2>&1'
check "TLS config written"               'grep -q X25519MLKEM768 "$T/site/openssl-pq.cnf"'
check "RSA files unchanged"              '[ "$(cat "$T/site/server.key" "$T/site/certs/server.crt" "$T/site/client.pub" | cksum)" = "$sum_before" ]'

out=$("$PQS" migrate "$T/site")
check "second migrate skips"             'echo "$out" | grep -q "0 migrated"'

# Use the new keys.
printf 'session key material' > "$T/msg"
"$PQS" seal -k "$T/site/server.pq-kem.pub" -i "$T/msg" -o "$T/msg.sealed" --aad ctx
"$PQS" open -k "$T/site/server.pq-kem.key" -i "$T/msg.sealed" -o "$T/msg.opened" --aad ctx
check "seal then open round trip"        'cmp -s "$T/msg" "$T/msg.opened"'
check "open with wrong aad fails"        '! "$PQS" open -k "$T/site/server.pq-kem.key" -i "$T/msg.sealed" -o "$T/msg.bad" --aad other 2>/dev/null'

"$PQS" sign -k "$T/site/server.pq-mldsa.key" -i "$T/msg" -o "$T/msg.sig"
check "sign then verify"                 '"$PQS" verify -k "$T/site/server.pq-mldsa.key" -i "$T/msg" -s "$T/msg.sig" >/dev/null'
printf 'x' >> "$T/msg"
check "verify rejects changed data"      '! "$PQS" verify -k "$T/site/server.pq-mldsa.key" -i "$T/msg" -s "$T/msg.sig" >/dev/null'

"$PQS" keygen slh-dsa -o "$T/fw.key" --pub "$T/fw.pub"
"$PQS" sign -k "$T/fw.key" -i "$T/msg" -o "$T/fw.sig"
check "SLH-DSA keygen, sign, verify"     '"$PQS" verify -k "$T/fw.pub" -i "$T/msg" -s "$T/fw.sig" >/dev/null'

"$PQS" rollback "$T/site"
check "rollback removes generated files" '[ ! -e "$T/site/server.pq-mldsa.key" ] && [ ! -e "$T/site/certs/server.pq.csr" ] && [ ! -e "$T/site/openssl-pq.cnf" ] && [ ! -e "$T/site/.pqswitch" ]'
check "rollback keeps RSA files"         '[ "$(cat "$T/site/server.key" "$T/site/certs/server.crt" "$T/site/client.pub" | cksum)" = "$sum_before" ]'
check "rollback keeps other files"       '[ -f "$T/site/readme.txt" ] && [ -f "$T/site/.git/hidden.key" ]'

[ $fail -eq 0 ] && echo "all CLI checks passed"
exit $fail
