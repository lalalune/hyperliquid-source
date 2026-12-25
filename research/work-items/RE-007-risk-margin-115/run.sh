#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
p=$(dirname "$0")
mkdir -p work
out=$(mktemp -d "${MARGIN_WORK:-work}/margin.XXXXXXXX")
echo "RE-007 #3916 margin metadata, node #115, Linux x86-64"
echo "bash research/work-items/RE-007-risk-margin-115/run.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
sha256sum src/node115-risk-spot-keyed-refresh/{Cargo.toml,Cargo.lock} "$p/"*.rs
export CFLAGS=-g0
# Map the installed Rust source root to the file stored in #115 Location 0x646ea38.
prefix=$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust
source_root=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860
for build in a b; do
    root="$out/$build"
    mkdir "$root"
    d="$root/deps"
    cargo +1.95.0 build -j1 --release --offline --locked \
        --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml \
        --target-dir "$d" >"$root/cargo.log" 2>&1 || { tail -n 20 "$root/cargo.log" >&2; exit 1; }
    d="$d/release/deps"
    jem=("$d"/libtikv_jemallocator-*.rlib)
    test "${#jem[@]}" = 1
    common=(+1.95.0 --edition=2024 --remap-path-prefix="$prefix=$source_root" -Copt-level=3 -Coverflow-checks=yes)
    rustc "${common[@]}" --crate-type=rlib -Cembed-bitcode=yes "$p/shared.rs" -o "$root/libshared.rlib"
    libs=(--extern shared="$root/libshared.rlib" -Ldependency="$d" --extern tikv_jemallocator="${jem[0]}")
    seed=("${common[@]}" "${libs[@]}" -Clto=thin -Csave-temps -Ccodegen-units=8 -Cllvm-args=-import-instr-limit=150)
    rustc "${seed[@]}" --out-dir "$root" "$p/seed.rs"
    echo "build $build complete"
done
mkdir "$out/negative"
rustc "${seed[@]}" --cfg value_only --out-dir "$out/negative" "$p/seed.rs"
rustc "${common[@]}" "${libs[@]}" --test "$p/seed.rs" -o "$out/seed-tests"
"$out/seed-tests" --test-threads=1 | sed 's/; finished in .*//'
python3 -B "$p/compare_margin.py" "$out" "$@"
