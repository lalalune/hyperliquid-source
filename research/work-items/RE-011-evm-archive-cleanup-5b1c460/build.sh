#!/usr/bin/env bash
set -eu
packet=$(cd "$(dirname "$0")" && pwd)
items=research/work-items
mkdir "$1"
cargo +1.95.0 build --release --locked --offline -j5 \
  --manifest-path "$items/RE-011-node115-evm-block-node-176cc20/harness/Cargo.toml" \
  --target-dir "$1/alloc"
lib=$1/alloc/release/deps
alloc=("$lib"/libtikv_jemallocator-*.rlib)
test "${#alloc[@]}" = 1
for variant in normal reversed; do
    out=$1/$variant
    mkdir "$out"
    {
        sed '/^pub trait TxHash/,$d' "$items/RE-011-node115-evm-signed-wire-176a1f0/lib.rs"
        echo 'type B64 = [u8; 8]; type Bloom = [u8; 256];'
        sed -n '/^pub struct Header {/,/^}/p' "$items/RE-011-evm-block-vectors-3da0cd0/probe.rs"
        cat "$packet/body.rs"
    } > "$out/drop.rs"
    if [[ $variant == reversed ]]; then
        sed -i '/^    pub transactions: /{N;s/\(.*\)\n\(.*\)/\2\n\1/;}' "$out/drop.rs"
    fi
    rustc +1.95.0 --edition=2021 --crate-type=bin --emit=obj -Copt-level=3 \
      -Coverflow-checks=y -Ccodegen-units=3 -Clto=thin -Ldependency="$lib" \
      --extern tikv_jemallocator="${alloc[0]}" "$out/drop.rs" --out-dir "$out"
done
