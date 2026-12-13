#!/usr/bin/env bash
set -eu
d=research/work-items/RE-010-node115-action-inner-writer
p=research/work-items/RE-010-node115-action-signer-entry
base=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
work="$PWD/work/action-wire-115"
build="$work/entry-proof"
target=x86_64-unknown-linux-gnu
t="$work/domain-proof/target"
u="$work/curve-locked/target"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
rustc +1.95.0 --version
cargo +1.95.0 --version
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
src="work/action-wire-115/inner-proof"
mkdir -p "$src"
# Instantiate two other tuple lengths in the same consumer as the inner tuple.
python3 - "$p/driver.rs" "$src/driver.rs" <<'PY'
from pathlib import Path
import sys
source, target = map(Path, sys.argv[1:])
text = source.read_text()
marker = "    typed::check_names();"
assert text.count(marker) == 1
target.write_text(text.replace(marker, marker + """
    let pair = black_box((0u64, 1u64));
    let data = rmp_serde::to_vec_named(&pair).unwrap();
    assert_eq!(data.as_slice(), &[0x92, 0, 1]);
    let data = rmp_serde::to_vec_named(&black_box((2u32, 3u32, 4u32, 5u32))).unwrap();
    assert_eq!(data.as_slice(), &[0x94, 2, 3, 4, 5]);"""))
PY
for i in 1 2; do
    out="$src/$i"
    mkdir -p "$out"
    "${rust[@]}" -Clto=thin -Csave-temps -Cllvm-args=--import-instr-limit=65 \
        --crate-name signing "${args[@]}" \
        --extern "recovered=$build/$i/libsigning.rlib" --extern "typed=$build/$i/libtyped.rlib" \
        --out-dir "$out" "$src/driver.rs"
done
