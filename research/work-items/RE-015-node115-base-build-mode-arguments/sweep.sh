#!/usr/bin/env bash
# Run 11 sweep: source-surface variants (harness/variants) and build knobs for 0x1568de0.
# Usage: sweep.sh OUT_DIR   (writes only below OUT_DIR; prints one compare.py summary per case)
set -u
P=$(cd "$(dirname "$0")" && pwd)
out=$1
for v in neg asstr letexpr strfrom into; do
    echo "== variant $v.rs"
    bash "$P/build.sh" "$out" "$P/harness/variants/$v.rs" >/dev/null && python3 "$P/compare.py" "$out/target/release/build_mode_app"
done
for cgu in 1 2 4 8 16 32; do
    echo "== BASE_CGU=$cgu"
    BASE_CGU=$cgu bash "$P/build.sh" "$out" >/dev/null && python3 "$P/compare.py" "$out/target/release/build_mode_app"
done
for fl in '-Cllvm-args=-inline-threshold=205 -Cllvm-args=-inlinehint-threshold=205' '-Ctarget-cpu=x86-64-v2' '-Cdebuginfo=1'; do
    echo "== EXTRA_RUSTFLAGS=$fl"
    EXTRA_RUSTFLAGS="$fl" bash "$P/build.sh" "$out" >/dev/null && python3 "$P/compare.py" "$out/target/release/build_mode_app"
done
