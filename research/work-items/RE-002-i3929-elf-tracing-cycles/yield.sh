#!/usr/bin/env bash
set -eu
p=research/work-items/RE-002-i3929-h2-tracing-log-census/harness
d=$1
mkdir -p "$d"
cp -r "$p"/{Cargo.toml,Cargo.lock,src} "$d/"
p=$d
sed -i 's/async { Ok::<_, std::convert::Infallible>(Response/async { tokio::task::yield_now().await; Ok::<_, std::convert::Infallible>(Response/' "$d/src/lib.rs"
grep -q 'yield_now().await' "$d/src/lib.rs"
export CFLAGS=-g0 CARGO_INCREMENTAL=0
flags=""
for spec in h2-0.3.26:h2 http-0.2.12:http-0.2.12 hyper-0.14.29:hyper bytes-1.11.1:bytes tokio-1.53.1:tokio; do
  path=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"${spec%:*}")
  test "${#path[@]}" = 1
  test -f "$path/Cargo.toml"
  flags+=" --remap-path-prefix=$path=/home/ubuntu/hl/code_Mainnet/z_vendor/${spec#*:}"
done
RUSTFLAGS="$flags" cargo +1.95.0 rustc --release --locked --offline -j4 --bin hl_h2_probe \
  --manifest-path "$p/Cargo.toml" --target-dir "$d/out" -- -Clink-arg=-Wl,--emit-relocs
cp "$d/out/release/hl_h2_probe" "$d/base"
sha256sum "$d/base"
