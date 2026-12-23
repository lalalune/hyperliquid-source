#!/usr/bin/env bash
# Usage: build.sh <new output directory>. Three builds of one source plus two source controls.
set -eu
out=$(realpath -m "$1")
mkdir "$out"
here=$(cd "$(dirname "$0")" && pwd)
parent=research/work-items/RE-011-evm-hyper-drop-3030f20
rustc +1.95.0 -Vv
sed '/^serde=(/,$d' "$parent/build.sh" >"$out/setup.sh"
cp "$parent/body.rs" "$out/"
bash "$out/setup.sh" "$out/probe"
cd "$out/probe/src"
python3 -B - "$here/db.rs" l/src/node.rs <<'PY'
import sys
new, path = open(sys.argv[1]).read(), sys.argv[2]
text = open(path).read()
a, b = text.index("#[derive(De)]\npub enum EvmDbSerde"), text.index("#[derive(De)]\npub struct EvmState")
open(path, "w").write(text[:a] + new + text[b:])
PY
serde=( "$HOME"/.cargo/registry/src/*/serde_core-1.0.229 )
rmp=( "$HOME"/.cargo/registry/src/*/rmp-serde-1.3.0 )
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$PWD=/reconstruction/system-seq --remap-path-prefix=${serde[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core --remap-path-prefix=${rmp[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde"
export CARGO_TARGET_DIR="$out/target"
build() {
    local name=$1; shift
    rm -f "$out"/target/release/deps/alt_evm_decode_bin-*
    cargo +1.95.0 rustc -p alt_evm_decode_bin -j5 --offline --locked --release --features bytes-seq -- "$@"
    mkdir "$out/$name"
    mv "$out"/target/release/deps/alt_evm_decode_bin-*.rcgu.o.rcgu.o "$out/$name/"
}
build plain
build near -Cllvm-args=-import-instr-limit=70
cp l/src/node.rs "$out/node.rs"
sed -i '/^impl Drop for EvmDb/d' l/src/node.rs
build nodrop
sed 's/pub block_hashes: L1Map/pub block_hashez: L1Map/' "$out/node.rs" >l/src/node.rs
build renamed
cp "$out/node.rs" l/src/node.rs
cat "$here/checks.rs" >>l/src/lib.rs
cargo +1.95.0 test -p alt_evm_decode -j5 --offline --locked --features bytes-seq --lib evm_state_checks
