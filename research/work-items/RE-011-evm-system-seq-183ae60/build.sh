#!/usr/bin/env bash
# Run from the repository root with a fresh destination under work/.
set -eu
packet=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir "$out"
cp -R research/work-items/RE-011-alt-evm-decoders/harness "$out/src"
cd "$out/src"
patch -p1 < "$packet/reader.patch"
if [[ ${2:-} == derived ]]; then
    # Restore the default enum visitor for the second TransactionSignedWire reader.
    sed -i -e "/^impl<'de> Deserialize<'de> for TransactionWire {/,/^}$/d" \
           -e '/^pub enum TransactionWire /i #[derive(De)]' l/src/lib.rs
fi
serde=( "$HOME"/.cargo/registry/src/*/serde_core-1.0.229 )
test -d "${serde[0]}"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$PWD=/reconstruction/system-seq --remap-path-prefix=${serde[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core"
export CARGO_TARGET_DIR="$PWD/../target"
cargo +1.95.0 build -j5 --offline --locked --release --features wire-only
