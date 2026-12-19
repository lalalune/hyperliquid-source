#!/usr/bin/env bash
set -eu
d=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir "$out"
cargo +1.95.0 build --release --locked --offline -j5 \
  --manifest-path research/work-items/RE-011-node115-evm-block-node-176cc20/harness/Cargo.toml \
  --target-dir "$out/deps"
lib=$out/deps/release/deps
set -- "$lib"/libtikv_jemallocator-*.rlib
test "$#" = 1
for variant in original reversed; do
  mkdir "$out/$variant"
  cp "$d/probe.rs" "$out/$variant/probe.rs"
  if [[ $variant == reversed ]]; then
    sed -i '/^    clone: /{N;s/\(.*\)\n\(.*\)/\2\n\1/;}' "$out/$variant/probe.rs"
  fi
  rustc +1.95.0 --edition=2021 --crate-type=bin --emit=obj -Copt-level=3 \
    -Coverflow-checks=y -Ccodegen-units=16 -Clto=thin -Ldependency="$lib" \
    --extern tikv_jemallocator="$1" "$out/$variant/probe.rs" --out-dir "$out/$variant"
done
