#!/usr/bin/env bash
# Tests release-build.sh's glibc check (#41) against small shared objects
# whose glibc symbol versions are pinned with .symver, so the answer does not
# depend on the glibc of the machine running it. Needs cc and objdump.
#
#   ./scripts/release-build-test.sh [test name]
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d -p "${TMPDIR:-/tmp}")
trap 'rm -rf "$work"' EXIT

# A shared object referencing exactly SYMBOL@VERSION from libc.
lib_needing() {
    local out=$1 symbol=$2 version=$3
    cat >"$work/src.c" <<EOF
__asm__(".symver $symbol,$symbol@$version");
extern void $symbol(void);
void use(void) { $symbol(); }
EOF
    cc -shared -fPIC -fno-builtin -o "$out" "$work/src.c"
}

expect() {
    local want=$1 name=$2; shift 2
    if "$@" >"$work/out" 2>&1; then got=0; else got=1; fi
    if [[ "$want" == pass && $got -eq 0 ]] || [[ "$want" == fail && $got -ne 0 ]]; then
        echo "ok   $name"
    else
        echo "FAIL $name (expected $want)"; sed 's/^/     /' "$work/out"
        failed=1
    fi
}

check_old_glibc_passes() {
    lib_needing "$work/old.so" memcpy GLIBC_2.2.5
    expect pass "$FUNCNAME" ./scripts/release-build.sh --check "$work/old.so"
}

check_newer_than_baseline_fails() {
    # pthread_create moved into libc proper at 2.34, above the 2.31 baseline.
    lib_needing "$work/new.so" pthread_create GLIBC_2.34
    expect fail "$FUNCNAME" ./scripts/release-build.sh --check "$work/new.so"
}

check_two_digit_minor_compares_numerically() {
    # 2.4 < 2.31: a string comparison would get this backwards.
    lib_needing "$work/v24.so" __stack_chk_fail GLIBC_2.4
    expect pass "$FUNCNAME" ./scripts/release-build.sh --check "$work/v24.so"
}

check_no_glibc_versions_fails() {
    printf 'void use(void) {}\n' >"$work/bare.c"
    cc -shared -fPIC -nostdlib -o "$work/bare.so" "$work/bare.c"
    expect fail "$FUNCNAME" ./scripts/release-build.sh --check "$work/bare.so"
}

check_unreadable_file_fails() {
    printf 'not an elf\n' >"$work/junk"
    expect fail "$FUNCNAME" ./scripts/release-build.sh --check "$work/junk"
}

# The full build, with zig, cargo-zigbuild, nfpm and cargo stubbed: the stub cargo
# accepts only a zigbuild at the baseline target and "builds" a binary that
# needs GLIBC_2.34. The build must stop there, before dist/ and Windows.
build_refuses_binary_newer_than_baseline() {
    lib_needing "$work/new.so" pthread_create GLIBC_2.34
    mkdir -p "$work/bin"
    printf '#!/bin/sh\n' >"$work/bin/zig"
    printf '#!/bin/sh\n' >"$work/bin/cargo-zigbuild"
    printf '#!/bin/sh\n' >"$work/bin/nfpm"
    cat >"$work/bin/cargo" <<EOF
#!/bin/sh
[ "\$*" = "zigbuild --release --target x86_64-unknown-linux-gnu.2.31" ] || { echo "stub cargo: unexpected: \$*" >&2; exit 99; }
mkdir -p "\$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release"
cp "$work/new.so" "\$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/firebreak"
EOF
    chmod +x "$work/bin/"*
    expect fail "$FUNCNAME" env PATH="$work/bin:$PATH" CARGO_TARGET_DIR="$work/target" \
        ./scripts/release-build.sh
    grep -q 'needs GLIBC_2.34' "$work/out" || {
        echo "FAIL $FUNCNAME (failed for another reason)"
        sed 's/^/     /' "$work/out"
        failed=1
    }
}

failed=0
tests=(check_old_glibc_passes check_newer_than_baseline_fails
    check_two_digit_minor_compares_numerically check_no_glibc_versions_fails
    check_unreadable_file_fails build_refuses_binary_newer_than_baseline)
for t in "${@:-${tests[@]}}"; do "$t"; done
exit "$failed"
