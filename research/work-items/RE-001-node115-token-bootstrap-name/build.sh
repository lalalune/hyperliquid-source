#!/usr/bin/env bash
set -eu
out=$1
p=research/work-items/RE-010-node115-l1-shared-hash-byte-matches/harness
mkdir "$out"
cargo +1.95.0 build -j4 --offline --locked --release --manifest-path "$p/Cargo.toml" \
  --target-dir "$out/jem" -p tikv-jemallocator
d="$out/jem/release/deps"
{
  echo '#[global_allocator] static J: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;'
  sed -n '/^\/\/\/ Complete constant-string producer/,/^}/p' src/node115-token-id/name-gate/src/policy.rs
  echo 'fn main() {std::hint::black_box(first_token_name as *const ());}'
} >"$out/coin.rs"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0 \
    -Clinker=true -Clto=thin -Csave-temps -Ccodegen-units=16 \
    -L dependency="$d" --extern tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib) \
    "$out/coin.rs" --out-dir "$out"
