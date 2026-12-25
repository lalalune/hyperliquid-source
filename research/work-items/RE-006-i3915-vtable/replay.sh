#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
out="${1:?usage: replay.sh BUILD_DIRECTORY [--registry] [--write]}"
shift
mkdir -p "$out"
out="$(cd "$out" && pwd)"
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR="$out/target" CARGO_BUILD_JOBS=1
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
cd "$root"
rustc -Vv
cargo -V
gcc --version | sed -n 1p
python3 -B -c 'import sys,capstone,elftools; print(sys.version, "capstone",capstone.__version__, "pyelftools",elftools.__version__)'
function build_witness() {
    local name="$1"
    shift
    cargo rustc --manifest-path "$here/Cargo.toml" --offline --locked --release --bin ob_slots -- \
        -Csymbol-mangling-version=v0 -Clink-arg=-Wl,--emit-relocs "$@" >"$out/$name.log" 2>&1 || {
        tail -n 40 "$out/$name.log"
        exit 1
    }
    tail -n 1 "$out/$name.log"
    cp "$CARGO_TARGET_DIR/release/ob_slots" "$out/$name.elf"
}
build_witness main
build_witness map -Cllvm-args=-import-instr-limit=40
python3 -B "$here/verify.py" "$out" "$@"
python3 -B "$here/tif_edge.py" "$out"
