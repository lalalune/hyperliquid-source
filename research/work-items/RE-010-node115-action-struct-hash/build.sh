#!/usr/bin/env bash
# Run RE-010-node115-action-signer-entry/build.sh first for the pinned inputs.
set -eu
d=research/work-items/RE-010-node115-action-struct-hash
p=research/work-items/RE-010-node115-action-signer-entry
work="$PWD/work/action-wire-115"
target=x86_64-unknown-linux-gnu
t="$work/domain-proof/target"
u="$work/curve-locked/target"
export CARGO_NET_OFFLINE=true
rustc +1.95.0 --version
args=()
for name in ethers_core tikv_jemallocator anyhow secp256k1 serde rmp_serde; do
    dir=$t
    if test "$name" = secp256k1; then dir=$u; fi
    lib=("$dir/$target/release/deps"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1
    args+=(--extern "$name=${lib[0]}")
done
for dir in "$t" "$u"; do
    args+=(-L "dependency=$dir/$target/release/deps" -L "dependency=$dir/release/deps")
done
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target")
src="$work/struct-proof"
mkdir -p "$src"
# Change only the placement and implementation of Chain's Display.
python3 - "$p/typed.rs" "$src/typed.rs" <<'PY'
from pathlib import Path
import sys
src, dst = map(Path, sys.argv[1:])
s = src.read_text()
first, last = s.index("#[derive(Copy"), s.index("pub struct Send")
assert s[first:last].count("pub enum Chain") == 1
dst.write_text(s[:first] + "pub use network::Chain;\n" + s[last:])
PY
cp "$p/names.tsv" "$src/"
for i in 1 2; do
    out="$work/struct-proof/$i"
    mkdir -p "$out"
    "${rust[@]}" -Ccodegen-units=8 -Cembed-bitcode=yes --crate-name network --crate-type rlib \
        --out-dir "$out" "$d/chain.rs"
    "${rust[@]}" -Ccodegen-units=8 -Cembed-bitcode=yes --crate-name typed --crate-type rlib "${args[@]}" \
        --extern "network=$out/libnetwork.rlib" --out-dir "$out" "work/action-wire-115/struct-proof/typed.rs"
    "${rust[@]}" -Clto=thin -Csave-temps --crate-name signing "${args[@]}" -L "dependency=$out" \
        --extern "recovered=$work/entry-proof/$i/libsigning.rlib" --extern "typed=$out/libtyped.rlib" \
        --out-dir "$out" "$p/driver.rs"
    # A second, explicitly separate experiment only for the upstream field encoder.
    mkdir -p "$out/field"
    "${rust[@]}" -Clto=thin -Csave-temps -Cllvm-args=--tail-dup-placement-aggressive-threshold=1 \
        --crate-name signing "${args[@]}" -L "dependency=$out" \
        --extern "recovered=$work/entry-proof/$i/libsigning.rlib" --extern "typed=$out/libtyped.rlib" \
        --out-dir "$out/field" "$p/driver.rs"
done
