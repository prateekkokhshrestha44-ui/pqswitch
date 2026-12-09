#!/bin/sh
# Licence checks end to end, with a throwaway vendor key.
#   tests/license_test.sh PQSWITCH_LICENSETEST_BINARY scripts/license-vendor.sh
set -u
PQ=$1
VENDOR=$2
"$PQ" check >/dev/null 2>&1 || { echo "OpenSSL 3.5+ not available, skipping"; exit 77; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/home" XDG_CONFIG_HOME= PQSWITCH_LICENSE=
mkdir -p "$HOME"
export PQSWITCH="$PQ" PQSWITCH_VENDOR_DIR="$work/vendor" PQSWITCH_VENDOR_PUB="$work/vendor-pub.pem"
pass=0 failn=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
expect() { # expect CODE DESC cmd...
    want=$1 desc=$2; shift 2
    "$@" > "$work/out" 2>&1; got=$?
    if [ "$got" = "$want" ]; then ok "$desc"; else bad "$desc (exit $got, wanted $want)"; cat "$work/out"; fi
}

# A folder with one RSA key to migrate.
mkdir -p "$work/site"
"$PQ" keygen ml-dsa -o "$work/unused.key" >/dev/null 2>&1
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/site/app.key" 2>/dev/null \
    || { echo "cannot make an RSA key with openssl, skipping"; exit 77; }

# Without a vendor key built in or given, licences are off and migrate works.
expect 0 "no vendor key: status says checks are off" "$PQ" license status
grep -q "checks are off" "$work/out" || bad "status text without vendor key"

expect 0 "vendor init" "$VENDOR" init
[ "$(stat -c %a "$work/vendor/vendor.key" 2>/dev/null || stat -f %Lp "$work/vendor/vendor.key")" = 600 ] \
    && ok "signing key is mode 600" || bad "signing key mode"
export PQSWITCH_VENDOR_PUBKEY_FILE="$work/vendor-pub.pem"

expect 1 "no licence: status reports none" "$PQ" license status
expect 0 "no licence: dry run still works" "$PQ" migrate "$work/site" --dry-run
expect 3 "no licence: migrate is refused" "$PQ" migrate "$work/site"
grep -q "needs a pq-switch licence" "$work/out" || bad "refusal message"
[ ! -e "$work/site/app.pq-mldsa.key" ] && ok "refused migrate wrote nothing" || bad "refused migrate wrote files"

cd "$work"
expect 0 "issue licence" "$VENDOR" issue --id INV-TEST-1 --licensee "Test Co" --email t@example.com --plan standard --months 1 -o good.txt
expect 0 "install licence" "$PQ" license install good.txt
[ -f "$HOME/.config/pqswitch/license" ] && ok "installed to ~/.config/pqswitch/license" || bad "install path"
expect 0 "status shows valid licence" "$PQ" license status
grep -q "Test Co" "$work/out" || bad "status shows licensee"
expect 0 "licensed migrate works" "$PQ" migrate "$work/site"
[ -e "$work/site/app.pq-mldsa.key" ] && ok "migrate wrote keys" || bad "migrate wrote keys"
expect 0 "rollback works" "$PQ" rollback "$work/site"

# Tampering: change the licensee.
sed 's/^licensee: Test Co$/licensee: Other Co/' good.txt > tampered.txt
expect 1 "tampered licence refused at install" "$PQ" license install tampered.txt
grep -q "signature check failed" "$work/out" || bad "tamper message"
mkdir -p "$work/empty"
HOME="$work/empty" PQSWITCH_LICENSE="$work/tampered.txt" "$PQ" migrate "$work/site" >/dev/null 2>&1
[ $? = 3 ] && ok "tampered licence does not unlock migrate" || bad "tampered licence unlocked migrate"

# Expired.
expect 0 "issue expired licence" "$VENDOR" issue --id INV-TEST-2 --licensee "Old Co" --plan standard --expires 2020-01-01 -o old.txt
expect 1 "expired licence refused at install" "$PQ" license install old.txt
grep -q "expired" "$work/out" || bad "expired message"

# Signed by someone else.
mkdir -p "$work/other"
PQSWITCH_VENDOR_DIR="$work/other/v" PQSWITCH_VENDOR_PUB="$work/other/pub.pem" "$VENDOR" init >/dev/null 2>&1
PQSWITCH_VENDOR_DIR="$work/other/v" "$VENDOR" issue --id X --licensee Forger --plan priority --months 12 -o forged.txt >/dev/null 2>&1
expect 1 "licence from another key refused" "$PQ" license install forged.txt

# Garbage.
echo "hello" > junk.txt
expect 1 "non-licence file refused" "$PQ" license install junk.txt

expect 0 "remove licence" "$PQ" license remove
expect 3 "after remove, migrate is refused again" "$PQ" migrate "$work/site"

echo "$pass passed, $failn failed"
[ "$failn" = 0 ]
