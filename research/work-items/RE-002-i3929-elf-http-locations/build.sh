#!/usr/bin/env bash
set -eu
out="$PWD/work/$1"
bash research/work-items/RE-002-i3929-elf-http-read/build.sh "$1"
repo="$PWD/research/work-items"
flags="-C save-temps"
for spec in h2-0.3.26:h2 http-0.2.12:http-0.2.12 hyper-0.14.29:hyper bytes-1.11.1:bytes tokio-1.53.1:tokio; do
  path=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"${spec%:*}")
  test "${#path[@]}" = 1
  test -f "$path/Cargo.toml"
  flags+=" --remap-path-prefix=$path=/home/ubuntu/hl/code_Mainnet/z_vendor/${spec#*:}"
done
RUSTFLAGS="$flags" cargo +1.95.0 build --release --locked --offline -j4 \
  --manifest-path "$repo/RE-002-i3929-h2-tracing-log-census/harness/Cargo.toml" --target-dir "$out/stock"
deps="$out/stock/release/deps"
args=()
for c in http bytes tokio; do
  lib=("$deps"/lib"$c"-*.rlib)
  test "${#lib[@]}" = 1
  args+=(--extern "$c=$lib")
done
rustc +1.95.0 --edition=2021 --crate-type=lib --emit=obj -Copt-level=0 \
  -Coverflow-checks=yes -Cdebug-assertions=no -L "dependency=$deps" "${args[@]}" \
  "$(dirname "$0")/aux.rs" -o "$out/aux.o"
opts=(-Clinker-plugin-lto=no -Copt-level=0 -Ccodegen-units=1 --emit=obj)
stock=(--manifest-path "$repo/RE-002-i3929-h2-tracing-log-census/harness/Cargo.toml" --target-dir "$out/stock")
for c in h2 tokio; do
  RUSTFLAGS="$flags" cargo +1.95.0 rustc --release --locked --offline -j1 "${stock[@]}" -p "$c" --lib -- "${opts[@]}"
done
RUSTFLAGS="$flags" cargo +1.95.0 rustc --release --locked --offline -j2 "${stock[@]}" --lib -- "${opts[@]}"
cd "$out/fork"
export RUSTFLAGS="$flags --remap-path-prefix=$PWD/hyper-fork=z_forks/hyper-fork --remap-path-prefix=hyper-fork=z_forks/hyper-fork"
cargo +1.95.0 rustc --release --locked --offline -j2 --target-dir "$out/client" --lib -- "${opts[@]}"
cargo +1.95.0 rustc --release --locked --offline -j2 --target-dir "$out/client" -p hyper --lib -- "${opts[@]}"
