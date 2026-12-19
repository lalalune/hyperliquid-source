#!/usr/bin/env bash
# Static object probe, from repo root. The linker is a no-op.
set -euo pipefail
p=$(dirname "$0")
out=${1:-$(mktemp -d work/spot-route.XXXXXXXX)}
echo "$out"
export CFLAGS=-g0
cargo +1.95.0 rustc --locked --offline --release -j 3 \
  --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml \
  --target-dir "$out" -p tikv-jemallocator --lib -- -Cembed-bitcode=yes
deps=$out/release/deps
libs=("$deps"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
for build in a b; do
    mkdir "$out/$build"
    rustc +1.95.0 -O --edition=2021 -Coverflow-checks=yes -Ccodegen-units=16 \
      -Csave-temps -Clinker=true -Ldependency="$deps" --extern tikv_jemallocator="${libs[0]}" \
      "$p/route.rs" -o "$out/$build/route"
done
