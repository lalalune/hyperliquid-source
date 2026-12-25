#!/usr/bin/env bash
set -eu
p=research/work-items/RE-002-i3929-h2-tracing-log-census/harness
d=$1
mkdir -p "$d/slab"
cp -r "$p/src" "$p"/Cargo.{toml,lock} "$d/slab/"
p=$d/slab
patch --batch --fuzz=0 "$p/Cargo.lock" <"$(dirname "$0")/slab.patch"
echo "915ba011be5aad3a523fcb83b340530c00a5ea3daa25be3fa84473dc28d7fe70  $p/Cargo.lock" | sha256sum -c -
export CFLAGS=-g0 CARGO_INCREMENTAL=0
flags=""
for spec in h2-0.3.26:h2 http-0.2.12:http-0.2.12 hyper-0.14.29:hyper bytes-1.11.1:bytes tokio-1.53.1:tokio; do
  path=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"${spec%:*}")
  test "${#path[@]}" = 1
  test -f "$path/Cargo.toml"
  flags+=" --remap-path-prefix=$path=/home/ubuntu/hl/code_Mainnet/z_vendor/${spec#*:}"
done
RUSTFLAGS="$flags" cargo +1.95.0 rustc --release --locked --offline -j2 --bin hl_h2_probe \
  --manifest-path "$p/Cargo.toml" --target-dir "$d/out" -- -Clink-arg=-Wl,--emit-relocs
cp "$d/out/release/hl_h2_probe" "$d/old"
sha256sum "$d/old"
