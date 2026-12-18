#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
src=research/work-items/RE-001-node115-foundation-bytes-visit-seq-cgu/harness
out=$(mktemp -d work/risk-ref-guard.XXXXXXXX)
echo "$out" >&2
cp -R "$src" "$out/harness"
h="$out/harness"
sed -i 's/"inline-more"/"inline-more", "allocator-api2"/' "$h/l/Cargo.toml"
echo 'allocator-api2 = { path = "../../../research/work-items/RE-008-node115-serde-json-newtype-variant/harness/vendor/allocator-api2-0.2.18" }' >>"$h/Cargo.toml"
sed -i 's|../../../../src/|../../../src/|g' "$h/Cargo.toml"
cp "research/work-items/RE-007-risk-spot-clearinghouse-sequence/Cargo.lock" "$h/"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
export RUSTFLAGS="--remap-path-prefix=$PWD=. -Csymbol-mangling-version=v0"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0
dep=work/risk-spot-seq-deps
cargo +1.95.0 build --manifest-path "$h/l/Cargo.toml" --lib --locked --offline --release -j4 --target x86_64-unknown-linux-gnu --target-dir "$dep" >"$out/cargo.log" 2>&1
d=$dep/x86_64-unknown-linux-gnu/release/deps
args=(-Ldependency="$d" -Ldependency="$dep/release/deps")
for name in alt_u256 serde rmp rmp_serde bytes hashbrown rustc_hash indexmap; do
    files=("$d"/lib"$name"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$name=${files[0]}")
done
files=("$d"/libalt_state_decode-*.rlib)
test "${#files[@]}" = 1
args+=(--extern "state=${files[0]}")
sed '/^fn main()/,$d' "$h/b/src/main.rs" >"$out/probe.rs"
sed '$d' research/work-items/RE-007-risk-reference-oracle-messagepack/entry.rs >>"$out/probe.rs"
cat "$p/retain.rs" >>"$out/probe.rs"
for variant in a b; do
    mkdir "$out/$variant"
    rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-import-instr-limit=65 -A unused "${args[@]}" --out-dir "$out/$variant" "$out/probe.rs"
done
python3 -B "$p/verify.py" "$out" "$@"
