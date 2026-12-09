#!/bin/sh
# Issue pq-switch licence files. For the vendor only, never for customers.
#
#   scripts/license-vendor.sh init
#       Creates the licence signing key in ~/.pqswitch-vendor/vendor.key (keep it
#       secret and backed up) and writes its public half to license/vendor-pub.pem,
#       which gets built into pqswitch. Commit license/vendor-pub.pem.
#
#   scripts/license-vendor.sh issue --id INV-2026-001 --licensee "Example Ltd" \
#       --email ops@example.com --plan standard --months 1 [-o FILE]
#       Writes a signed licence file (default: pqswitch-license-ID.txt) to email
#       to the customer. Use --expires YYYY-MM-DD instead of --months for a fixed date.
#
#   scripts/license-vendor.sh show FILE
#       Prints a licence's fields.
#
# Environment: PQSWITCH (pqswitch command, default "pqswitch"),
# PQSWITCH_VENDOR_DIR (default ~/.pqswitch-vendor), PQSWITCH_VENDOR_PUB
# (default license/vendor-pub.pem in this repository).
set -eu
PQ=${PQSWITCH:-pqswitch}
VDIR=${PQSWITCH_VENDOR_DIR:-$HOME/.pqswitch-vendor}
KEY="$VDIR/vendor.key"
here=$(cd "$(dirname "$0")/.." && pwd)
PUB=${PQSWITCH_VENDOR_PUB:-$here/license/vendor-pub.pem}

fail() { echo "license-vendor: $*" >&2; exit 1; }

b64() {
    if command -v openssl >/dev/null 2>&1; then openssl base64 -A < "$1"
    else base64 < "$1" | tr -d '\n'; fi
}

add_months() {   # add_months N -> YYYY-MM-DD, today + N months
    date -v+"$1"m +%Y-%m-%d 2>/dev/null || date -d "+$1 month" +%Y-%m-%d
}

clean() {        # one line, no colon-confusing newlines
    printf '%s' "$1" | tr -d '\r\n'
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case "$cmd" in
init)
    [ -e "$KEY" ] && fail "$KEY already exists. Remove it only if you mean to invalidate every licence issued with it."
    [ -e "$PUB" ] && fail "$PUB already exists."
    mkdir -p "$VDIR" "$(dirname "$PUB")"
    chmod 700 "$VDIR"
    "$PQ" keygen ml-dsa -o "$KEY" --pub "$PUB"
    echo "Signing key: $KEY (mode 600). Back it up somewhere safe and private."
    echo "Public key:  $PUB. Commit it and rebuild pqswitch to turn licence checks on."
    ;;
issue)
    id= licensee= email= plan= months= expires= out=
    while [ $# -gt 0 ]; do
        case "$1" in
        --id) id=$(clean "$2"); shift 2 ;;
        --licensee) licensee=$(clean "$2"); shift 2 ;;
        --email) email=$(clean "$2"); shift 2 ;;
        --plan) plan=$(clean "$2"); shift 2 ;;
        --months) months=$2; shift 2 ;;
        --expires) expires=$2; shift 2 ;;
        -o) out=$2; shift 2 ;;
        *) fail "unknown option $1" ;;
        esac
    done
    [ -n "$id" ] && [ -n "$licensee" ] && [ -n "$plan" ] || fail "--id, --licensee and --plan are required"
    [ -r "$KEY" ] || fail "no signing key at $KEY (run: $0 init)"
    if [ -z "$expires" ]; then
        [ -n "$months" ] || fail "give --months N or --expires YYYY-MM-DD"
        expires=$(add_months "$months")
    fi
    case "$expires" in
    [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
    *) fail "--expires must be YYYY-MM-DD" ;;
    esac
    out=${out:-pqswitch-license-$(printf '%s' "$id" | tr -c 'A-Za-z0-9._-' '_').txt}
    [ -e "$out" ] && fail "$out already exists"
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    {
        echo "product: pq-switch"
        echo "id: $id"
        echo "licensee: $licensee"
        [ -n "$email" ] && echo "email: $email"
        echo "plan: $plan"
        echo "issued: $(date +%Y-%m-%d)"
        echo "expires: $expires"
    } > "$tmp/body"
    "$PQ" sign -k "$KEY" -i "$tmp/body" -o "$tmp/sig" >/dev/null
    {
        echo "-----BEGIN PQSWITCH LICENSE-----"
        cat "$tmp/body"
        echo "-----SIGNATURE-----"
        b64 "$tmp/sig" | fold -w 64
        echo
        echo "-----END PQSWITCH LICENSE-----"
    } > "$out"
    echo "Wrote $out (expires $expires). Email it to the customer; they run:"
    echo "  pqswitch license install $(basename "$out")"
    ;;
show)
    [ $# -ge 1 ] || fail "usage: $0 show FILE"
    sed -n '/^-----BEGIN PQSWITCH LICENSE-----$/,/^-----SIGNATURE-----$/p' "$1" | sed '1d;$d'
    ;;
*)
    sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
