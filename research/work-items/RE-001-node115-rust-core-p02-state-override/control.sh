#!/usr/bin/env bash
# Negative control: the same sources split into a library crate (rpc trait, server, module) and a binary crate
# (allocator and main), built like build.sh. Usage: control.sh TARGET_DIR
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: control.sh TARGET_DIR}
mkdir -p "$out/crate/src"
out=$(cd "$out" && pwd)
cp "$here/crate/Cargo.toml" "$here/crate/Cargo.lock" "$out/crate/"
python3 - "$here/crate/src/main.rs" "$out/crate/src" <<'EOF'
import sys
src = open(sys.argv[1]).read()
cut = src.index('#[global_allocator]')
open(sys.argv[2] + '/lib.rs', 'w').write(src[:cut])
open(sys.argv[2] + '/main.rs', 'w').write('use evm_rpc_api::*;\n' + src[cut:])
EOF
cd "$out/crate"
sysroot=$(rustc +1.95.0 --print sysroot)
CARGO_INCREMENTAL=0 RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps --remap-path-prefix=$out/crate=/home/ubuntu/hl/code_Mainnet --remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860" \
    cargo +1.95.0 build --release --offline --locked --target-dir "$out/target"
