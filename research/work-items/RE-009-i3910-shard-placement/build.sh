#!/usr/bin/env bash
# Linux x86-64. Run at repository root. All outputs go to a fresh scratch path.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
repo=$PWD
s="$repo/research/work-items"
mkdir "$1"
d=$(cd "$1" && pwd)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUSTUP_TOOLCHAIN=1.95.0
export LIBCLANG_PATH=${LIBCLANG_PATH:-/usr/lib/llvm-18/lib}
export CARGO_TARGET_DIR="$d/target" RUSTFLAGS="-C save-temps"
rustc -Vv
cargo -V
python3 -B "$p/route.py" "$d/layout"
(
  cd "$d/layout/research/work-items/RE-009-node115-storage-shard-router-byte-matches"
  cargo build --release --locked --offline -j1
)
for profile in NvTestnet Ea2 RpcMainnet2 NvMainnet; do
    home="$(mktemp -d "$d/home.XXXXXXXX")"
    mkdir -p "$home/hl/code"
    printf '{"aws_name":"%s"}\n' "$profile" >"$home/hl/code/static_config"
    HOME="$home" LINER_FLUSH_PERIOD=60 "$CARGO_TARGET_DIR/release/shard-router" "$home"
done
mkdir -p "$d/keys/src"
cp "$s"/RE-009-node115-db-prefix-key/{Cargo.toml,Cargo.lock} "$d/keys/"
cp "$p/keys.rs" "$d/keys/src/main.rs"
cargo build --offline --locked --release -j1 --manifest-path "$d/keys/Cargo.toml"
"$CARGO_TARGET_DIR/release/prefix_key"
echo 'synthetic key checks passed'
# The slot probe provides C declarations only. Never execute the resulting binary.
RUSTFLAGS="$RUSTFLAGS -C link-arg=-Wl,--unresolved-symbols=ignore-all" \
    cargo build --offline --locked --release -j1 \
      --manifest-path "$s/RE-009-node115-db-table-delete/Cargo.toml"
python3 -B "$p/extract.py" "$CARGO_TARGET_DIR/release/deps" >"$d/compiler.json"
sha256sum "$d/compiler.json"
cmp "$p/compiler.json" "$d/compiler.json"
echo "compiler record reproduced"
