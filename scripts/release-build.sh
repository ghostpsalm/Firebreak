#!/usr/bin/env bash
# Builds both release binaries, and the Linux packages made from the first,
# into dist/ — the only path a published asset should come from (#41, #45).
#
#   ./scripts/release-build.sh               build dist/firebreak-linux-x86_64,
#                                            dist/firebreak.exe and the .deb,
#                                            .rpm and Arch packages
#   ./scripts/release-build.sh --check FILE  only run the glibc check on FILE
#
# v0.7.82's Linux asset was linked on a workstation with glibc 2.43, so it
# asked for GLIBC_2.43 and would not load on Ubuntu 24.04, Debian or RHEL 9 —
# and install.sh and self-update both ship that one asset. The Linux binary is
# therefore linked by cargo-zigbuild against a pinned glibc baseline, and the
# result is checked here rather than trusted: a binary that needs anything
# newer than the baseline fails the build, whatever machine ran it.
#
# Signing (.minisig), publishing and install/winget/refresh.sh stay the
# owner's steps. This script never signs and never uploads.
set -euo pipefail
cd "$(dirname "$0")/.."

# The oldest glibc the Linux binary may require. Raising it drops distros:
# 2.31 is Ubuntu 20.04, Debian 11 and RHEL 9 (2.34) and later; RHEL 8 (2.28)
# is already out. Keep README.md and install/README.md in step.
GLIBC_BASELINE=2.31

# Fails unless every GLIBC_ symbol version FILE needs is at most the baseline.
check_glibc() {
    local file=$1 syms highest
    syms=$(objdump -T "$file") || {
        echo "!! cannot read the dynamic symbols of $file" >&2
        return 1
    }
    highest=$({ grep -o 'GLIBC_[0-9][0-9.]*' <<<"$syms" || true; } | sed 's/^GLIBC_//' | sort -uV | tail -n 1)
    if [[ -z "$highest" ]]; then
        echo "!! $file names no GLIBC_ symbol version; refusing to call that compatible" >&2
        return 1
    fi
    if [[ "$(printf '%s\n%s\n' "$highest" "$GLIBC_BASELINE" | sort -V | tail -n 1)" != "$GLIBC_BASELINE" ]]; then
        echo "!! $file needs GLIBC_$highest, newer than the baseline GLIBC_$GLIBC_BASELINE" >&2
        return 1
    fi
    echo "$file: highest glibc symbol version GLIBC_$highest (baseline $GLIBC_BASELINE)"
}

if [[ "${1:-}" == "--check" ]]; then
    [[ $# -eq 2 ]] || { echo "usage: $0 --check FILE" >&2; exit 2; }
    command -v objdump >/dev/null 2>&1 || { echo "!! objdump (binutils) is missing" >&2; exit 1; }
    check_glibc "$2"
    exit
fi
[[ $# -eq 0 ]] || { echo "usage: $0 [--check FILE]" >&2; exit 2; }

# A global RUSTFLAGS overrides the per-target CARGO_TARGET_*_RUSTFLAGS that
# carries the Windows winpthreads path, and would leak into the zig link too.
if [[ -n "${RUSTFLAGS:-}" ]]; then
    echo "!! RUSTFLAGS is set; unset it — it overrides the per-target flags this build relies on" >&2
    exit 1
fi

# Prerequisites, checked up front and all at once, as in gate.sh.
echo "== prerequisites =="
missing=()
command -v cargo >/dev/null 2>&1 || missing+=("cargo (Rust toolchain — https://rustup.rs)")
command -v zig >/dev/null 2>&1 || missing+=("zig")
command -v cargo-zigbuild >/dev/null 2>&1 || missing+=("cargo-zigbuild")
command -v objdump >/dev/null 2>&1 || missing+=("objdump (binutils)")
command -v nfpm >/dev/null 2>&1 || missing+=("nfpm")
command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 || missing+=("x86_64-w64-mingw32-gcc (mingw-w64)")
if command -v rustc >/dev/null 2>&1; then
    [[ -d "$(rustc --print sysroot)/lib/rustlib/x86_64-pc-windows-gnu" ]] ||
        missing+=("the x86_64-pc-windows-gnu target (rustup target add x86_64-pc-windows-gnu)")
fi
if (( ${#missing[@]} )); then
    echo "!! the release build cannot run — missing:" >&2
    printf '!!   - %s\n' "${missing[@]}" >&2
    echo "!! zig, cargo-zigbuild and nfpm: nix shell nixpkgs#cargo-zigbuild nixpkgs#zig nixpkgs#nfpm" >&2
    exit 1
fi

target=${CARGO_TARGET_DIR:-target}

echo "== linux (glibc $GLIBC_BASELINE) =="
cargo zigbuild --release --target "x86_64-unknown-linux-gnu.$GLIBC_BASELINE"
# Checked before it is copied, so a failed check leaves nothing in dist/ that
# could be mistaken for a release asset.
check_glibc "$target/x86_64-unknown-linux-gnu/release/firebreak"
mkdir -p dist
cp "$target/x86_64-unknown-linux-gnu/release/firebreak" dist/firebreak-linux-x86_64

echo "== windows =="
# The mingw link needs winpthreads' libpthread.a. .factory/fleet.nix exports
# this variable on fleet hosts; until that is deployed, ask nix for the path.
if [[ -z "${CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS:-}" ]] && command -v nix >/dev/null 2>&1; then
    pthreads=$(nix build --no-link --print-out-paths nixpkgs#pkgsCross.mingwW64.windows.pthreads)
    export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="-Lnative=$pthreads/lib"
fi
cargo build --release --target x86_64-pc-windows-gnu
cp "$target/x86_64-pc-windows-gnu/release/firebreak.exe" dist/firebreak.exe

echo "== packages =="
# The same bytes as the portable asset, so a packaged install runs exactly
# what was checked above. The file names are the ones the binary's
# package-managed update message tells users to install (src/update.rs).
VERSION=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
[[ -n "$VERSION" ]] || { echo "!! cannot read the version from Cargo.toml" >&2; exit 1; }
export VERSION
packages=(
    "deb:dist/firebreak_${VERSION}_amd64.deb"
    "rpm:dist/firebreak-${VERSION}-1.x86_64.rpm"
    "archlinux:dist/firebreak-${VERSION}-1-x86_64.pkg.tar.zst"
)
for entry in "${packages[@]}"; do
    nfpm package -f packaging/nfpm.yaml -p "${entry%%:*}" -t "${entry#*:}"
done

echo "== built =="
sha256sum dist/firebreak-linux-x86_64 dist/firebreak.exe "${packages[@]#*:}"
echo "Not done here, and the owner's: sign both binaries (.minisig), publish them"
echo "with the three packages, and"
echo "run install/winget/refresh.sh against the published firebreak.exe."
