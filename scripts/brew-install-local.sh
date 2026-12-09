#!/bin/sh
# Install pqswitch with Homebrew from this checkout, without needing access
# to GitHub. Creates a local tap "pqswitch/local" holding a copy of
# Formula/pqswitch.rb that points at a tarball of the current commit.
#
#   scripts/brew-install-local.sh          install or reinstall
#   scripts/brew-install-local.sh remove   uninstall and remove the tap
set -eu
TAP=pqswitch/local
cd "$(dirname "$0")/.."

if [ "${1:-}" = "remove" ]; then
    brew uninstall --formula pqswitch 2>/dev/null || true
    brew untap "$TAP" 2>/dev/null || true
    echo "Removed pqswitch and the $TAP tap."
    exit 0
fi

if [ -n "$(git status --porcelain)" ]; then
    echo "Commit or stash your changes first: the package is built from the last commit." >&2
    exit 1
fi

version=$(sed -n 's/^project(pqswitch VERSION \([0-9.]*\).*/\1/p' CMakeLists.txt)
rev=$(git rev-parse --short HEAD)
cache="${HOME}/Library/Caches/pqswitch-local"
mkdir -p "$cache"
tarball="$cache/pq-switch-$version-$rev.tar.gz"
git archive --format=tar.gz --prefix="pq-switch-$version/" -o "$tarball" HEAD
sha=$(shasum -a 256 "$tarball" | cut -d' ' -f1)

brew tap-new --no-git "$TAP" >/dev/null 2>&1 || true
tapdir="$(brew --repository "$TAP")"
mkdir -p "$tapdir/Formula"
awk -v url="file://$tarball" -v sha="$sha" -v ver="$version" '
    /^  head / { print "  url \"" url "\""; print "  version \"" ver "\""; print "  sha256 \"" sha "\"" }
    { print }
' Formula/pqswitch.rb > "$tapdir/Formula/pqswitch.rb"

if brew list --formula pqswitch >/dev/null 2>&1; then
    brew reinstall --formula "$TAP/pqswitch"
else
    brew install --formula "$TAP/pqswitch"
fi
brew test "$TAP/pqswitch"
echo "Installed pqswitch $version ($rev): $(command -v pqswitch)"
