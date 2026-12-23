#!/usr/bin/env bash
# From the repository root, called by verify.py in a fresh local directory.
set -euo pipefail
p=research/work-items/RE-010-node115-i3924-step2-b
h=research/work-items/RE-001-i3917-bridge-retain-predicates/probe
out=$1
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 TMPDIR="$out"
# Keep Cargo unit hashes identical for the two independent target directories.
export RUSTFLAGS=""
opts=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 -Cllvm-args=-threads=1 "--remap-path-prefix=$PWD=repo")
for i in a b; do
    d="$out/$i"
    mkdir "$d"
    cargo +1.95.0 build --offline --locked --release -j1 -p support \
        --manifest-path "$h/Cargo.toml" --target-dir "$d" > "$d/deps.log" 2>&1 || { cat "$d/deps.log"; exit 1; }
    deps="$d/release/deps"
    chrono=("$deps"/libchrono-*.rlib)
    support=("$deps"/libsupport-*.rlib)
    common=("--extern" "chrono=$chrono" "-L" "dependency=$deps")
    # ThinLTO objects only. No executable or allocator is linked here.
    rustc "${opts[@]}" --crate-name pending --crate-type cdylib -Clto=thin \
        -Clinker=true -Csave-temps --out-dir "$d" "${common[@]}" \
        --extern "support=$support" "$p/pending.rs"
done
mkdir "$out/eager"
rustc "${opts[@]}" --cfg eager --crate-name pending --crate-type cdylib -Clto=thin \
    -Clinker=true -Csave-temps --out-dir "$out/eager" "${common[@]}" \
    --extern "support=$support" "$p/pending.rs"

# Use the system allocator for the native Rust fixture program. The original
# build probe declares unresolved jemalloc imports after the duration function.
sed '/^use std::alloc/,$d' "$h/base/src/lib.rs" > "$out/base.rs"
rustc "${opts[@]}" --crate-type rlib "$out/base.rs" -o "$out/libbase.rlib"
rustc "${opts[@]}" --crate-type rlib --crate-name support "$h/support/src/lib.rs" \
    --extern "base=$out/libbase.rlib" "${common[@]}" -o "$out/libsupport.rlib"
rustc "${opts[@]}" --cfg exercise "$p/pending.rs" -L "dependency=$out" \
    "${common[@]}" --extern "support=$out/libsupport.rlib" -o "$out/driver"
