#!/bin/sh
# Firebreak installer for Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/ghostpsalm/Firebreak/main/install/install.sh | sudo sh
#
# Installs the latest released binary to /usr/local/bin/firebreak and adds a
# desktop entry, so Firebreak appears in the application menu and asks for
# authorisation when launched.
#
# What it will not do: install something it could not check. If minisign or
# rsign is present the release signature is verified against the key pinned
# below and a mismatch aborts. If neither is present, the download is
# compared against the SHA-256 digest GitHub publishes for the release asset
# and a mismatch aborts. That proves the file arrived intact, not that
# Firebreak's author signed it, and the output says which check ran. If
# neither is possible either, the install continues —
# refusing would only push people to `curl | sh` something worse — but it
# says so plainly and prints the SHA-256 to compare against the release page.
#
# Options:
#   --prefix DIR   install directory (default /usr/local/bin)
#   --no-desktop   skip the application-menu entry
#   --uninstall    remove the binary, the entry and the launcher

set -eu

REPO="ghostpsalm/Firebreak"
ASSET="firebreak-linux-x86_64"
# The public key release assets are signed with — the same one pinned in the
# binary as TRUSTED_PUBLIC_KEY. A signature that does not verify against this
# is not a Firebreak release, whatever it claims.
PUBKEY="RWQqalkBegJ2f0SS5E5JvOJX6WnuZfhaCKYiSdOrmugiiZoufxFMTplC"

PREFIX="/usr/local/bin"
DESKTOP=1
UNINSTALL=0

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="${2:?--prefix needs a directory}"; shift 2 ;;
        --no-desktop) DESKTOP=0; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run this as root — it installs to $PREFIX and needs root anyway to audit the firewall.
Try:  curl -fsSL https://raw.githubusercontent.com/$REPO/main/install/install.sh | sudo sh"

TARGET="$PREFIX/firebreak"

if [ "$UNINSTALL" = 1 ]; then
    [ -x "$TARGET" ] && "$TARGET" --uninstall-desktop 2>/dev/null || true
    rm -f "$TARGET"
    say "Removed $TARGET and its desktop entry. The database at /var/lib/firebreak was left alone."
    exit 0
fi

case "$(uname -m)" in
    x86_64|amd64) ;;
    *) die "no release build for $(uname -m) — Firebreak publishes x86_64 only. Build from source instead." ;;
esac

command -v curl >/dev/null 2>&1 || die "curl is required"

TMP="$(mktemp -d)"
# shellcheck disable=SC2064
trap "rm -rf '$TMP'" EXIT INT TERM

# Ask which release is latest first and download that exact tag, so the
# digest describes the file fetched even if a release lands in between. The
# API reply is parsed with awk rather than jq, which is not on every box. An
# asset's "name" precedes its "digest", and a quote inside a JSON string is
# escaped, so neither pattern can match inside the release notes.
BASE="https://github.com/$REPO/releases/latest/download"
TAG=""
DIGEST=""
if API="$(curl -fsSL --proto '=https' --tlsv1.2 "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null)"; then
    TAG="$(printf '%s' "$API" | tr ',' '\n' \
        | sed -n 's/^[[:space:]{]*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    DIGEST="$(printf '%s' "$API" | tr ',' '\n' | awk -v want="$ASSET" '
        /^[[:space:]{]*"name":[[:space:]]*"[^"]*"/ {
            n = $0; sub(/^[[:space:]{]*"name":[[:space:]]*"/, "", n); sub(/".*/, "", n)
        }
        /^[[:space:]]*"digest":[[:space:]]*"sha256:[0-9a-f]+"/ && n == want {
            d = $0; sub(/.*"sha256:/, "", d); sub(/".*/, "", d); print d; exit
        }')"
    [ -n "$TAG" ] && BASE="https://github.com/$REPO/releases/download/$TAG"
fi
# Anything but 64 hex digits is not a digest to trust a comparison with.
printf '%s' "$DIGEST" | grep -Eq '^[0-9a-f]{64}$' || DIGEST=""
say "Downloading Firebreak ${TAG:-(latest)}…"
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$TMP/$ASSET" "$BASE/$ASSET" \
    || die "could not download $BASE/$ASSET"
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$TMP/$ASSET.minisig" "$BASE/$ASSET.minisig" \
    || say "note: no signature published alongside this release"

# Verify with whichever verifier is on the box. Both take the same arguments.
VERIFIER=""
for v in minisign rsign; do
    if command -v "$v" >/dev/null 2>&1; then VERIFIER="$v"; break; fi
done

if [ -n "$VERIFIER" ] && [ -f "$TMP/$ASSET.minisig" ]; then
    say "Verifying the signature with $VERIFIER…"
    printf 'untrusted comment: firebreak\n%s\n' "$PUBKEY" > "$TMP/firebreak.pub"
    "$VERIFIER" verify -p "$TMP/firebreak.pub" -x "$TMP/$ASSET.minisig" -m "$TMP/$ASSET" >/dev/null 2>&1 \
        || "$VERIFIER" verify -p "$TMP/firebreak.pub" -x "$TMP/$ASSET.minisig" "$TMP/$ASSET" >/dev/null 2>&1 \
        || die "the download did NOT verify against Firebreak's signing key — refusing to install it.
This is what that check is for: do not run the downloaded file."
    say "Signature verified."
else
    HASH=""
    if command -v sha256sum >/dev/null 2>&1; then
        HASH="$(sha256sum "$TMP/$ASSET" | awk '{print $1}')"
    fi
    say ""
    if [ -n "$DIGEST" ] && [ -n "$HASH" ]; then
        [ "$HASH" = "$DIGEST" ] || die "the download does NOT match the SHA-256 GitHub publishes for $TAG ($DIGEST) — refusing to install it.
Do not run the downloaded file."
        say "DIGEST MATCHED (signature not checked): the download matches the SHA-256"
        say "GitHub publishes for $TAG. That proves it arrived intact. It does not"
        say "prove Firebreak's author signed it: install minisign for that check."
    else
        say "NOT VERIFIED: neither minisign nor rsign is installed, and no published"
        say "digest could be compared, so nothing was checked. The download came over"
        say "HTTPS from GitHub."
        if [ -n "$HASH" ]; then
            say "SHA-256 of what was downloaded — compare it against the release page:"
            say "  $HASH"
        fi
        say "To check properly: install minisign and re-run this script."
    fi
    say ""
fi

install -d "$PREFIX"
install -m 0755 "$TMP/$ASSET" "$TARGET"
say "Installed $TARGET"

if [ "$DESKTOP" = 1 ]; then
    "$TARGET" --install-desktop || say "note: the desktop entry could not be installed; the binary is still usable from a terminal"
fi

say ""
say "Firebreak is installed. It needs root — that is why the menu entry asks"
say "for authorisation. From a terminal:  sudo firebreak"
