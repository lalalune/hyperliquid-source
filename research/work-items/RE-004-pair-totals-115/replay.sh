#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
idx=src/node115-risk-spot-hold-reserve
jem=research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness
mkdir -p work
out=$(mktemp -d work/pair-totals.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys, capstone, elftools; print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum "$p/totals.rs" "$p/controls.rs" "$idx/Cargo.lock" "$jem/Cargo.lock" \
    research/work-items/RE-010-node115-system-full-balance-identity/harness/l1/src/lib.rs
RUSTFLAGS=-Cembed-bitcode=yes cargo +1.95.0 build --release --locked --offline -j4 --manifest-path "$idx/Cargo.toml" --target-dir work/pair-totals-deps
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline -j4 --target x86_64-unknown-linux-gnu --manifest-path "$jem/Cargo.toml" --target-dir work/address8
d=work/pair-totals-deps/release/deps
j=work/address8/x86_64-unknown-linux-gnu/release/deps
maps=("$d"/libindexmap-*.rlib)
allocs=("$j"/libtikv_jemallocator-*.rlib)
test "${#maps[@]}" = 1 && test "${#allocs[@]}" = 1 || exit 1
flags=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=3
       -L "dependency=$d" --extern "indexmap=${maps[0]}"
       -L "dependency=$j" --extern "tikv_jemallocator=${allocs[0]}" --crate-name name)
for pass in first second; do
    for variant in newgvn stock; do
        dir="$out/$pass/$variant"
        mkdir -p "$dir"
        extra=()
        if [[ $variant == newgvn ]]; then extra=(-Cllvm-args=-enable-newgvn); fi
        rustc +1.95.0 "${flags[@]}" --crate-type staticlib -Clto=thin -Cllvm-args=-threads=1 \
            "${extra[@]}" -o "$dir/libn.a" "$p/totals.rs"
        (cd "$dir" && ar x libn.a $(ar t libn.a | grep '^libn.name.*o$'))
    done
done
rustc +1.95.0 "${flags[@]}" --test "$p/totals.rs" -o "$out/tests"
"$out/tests" --test-threads=1
python3 -B "$p/verify.py" "$out" "$@"
