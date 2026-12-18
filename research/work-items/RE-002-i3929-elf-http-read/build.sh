#!/usr/bin/env bash
set -eu
out="$PWD/work/$1"
mkdir "$out"
repo="$PWD/research/work-items"
flags="-C save-temps"
for spec in h2-0.3.26:h2 http-0.2.12:http-0.2.12 hyper-0.14.29:hyper bytes-1.11.1:bytes tokio-1.53.1:tokio; do
  path=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"${spec%:*}")
  test "${#path[@]}" = 1
  test -f "$path/Cargo.toml"
  flags+=" --remap-path-prefix=$path=/home/ubuntu/hl/code_Mainnet/z_vendor/${spec#*:}"
done
mkdir "$out/fork"
cp -r "$repo/RE-002-i3929-p01-hyper-fork-client/harness"/{Cargo.toml,Cargo.lock,src,hyper-fork.patch} "$out/fork/"
cd "$out/fork"
cp -r "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16 hyper-fork
cp -r "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-tls-0.5.0 hyper-tls-fork
chmod -R u+w hyper-fork
(cd hyper-fork && patch -p1 --fuzz=0 <../hyper-fork.patch)
export RUSTFLAGS="$flags --remap-path-prefix=$PWD/hyper-fork=z_forks/hyper-fork --remap-path-prefix=hyper-fork=z_forks/hyper-fork"
cargo +1.95.0 build --offline --locked --release --target-dir "$out/client" -j4
