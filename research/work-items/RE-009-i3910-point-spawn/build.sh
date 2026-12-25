#!/bin/bash
# Compile only. Do not execute the probe.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
base=research/work-items/RE-009-i3910-a-point-versions
t="$PWD/work/point-spawn-${1:?supply a fresh suffix}"
mkdir "$t"
mkdir "$t/probe"
cp "$p/probe.rs" "$t/probe/"
cp "$p/Cargo.lock.in" "$t/probe/Cargo.lock"
sed 's/features=\["rt-multi-thread","time","sync"\]/features=["full"]/' \
    "$base/Cargo.toml.in" >"$t/probe/Cargo.toml"
for dir in mio-1.2.5 socket2-0.6.5 parking_lot-0.12.3 parking_lot_core-0.9.12 \
           lock_api-0.4.14 scopeguard-1.2.0 tokio-macros-2.7.2; do
    printf '%s = { path = "../../../src/net-utils/vendor/%s" }\n' \
           "${dir%-*}" "$dir" >>"$t/probe/Cargo.toml"
done
# Resolve paths once so fresh probe directories can share a native dependency cache.
python3 - "$t/probe" <<'PYTHON'
from pathlib import Path
import sys
for file in ('Cargo.toml', 'probe.rs'):
    path = Path(sys.argv[1]) / file
    path.write_text(path.read_text().replace('../../../src/', str(Path('src').resolve()) + '/'))
PYTHON
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_PROFILE_RELEASE_LTO=thin
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$t/target}" CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
export CXXFLAGS='-O0 -g0' RUSTFLAGS='-C embed-bitcode=yes'
for units in 2 8; do
    cargo +1.95.0 rustc --manifest-path "$t/probe/Cargo.toml" --release --locked --offline \
        --bin block-join -- -C codegen-units="$units" -C save-temps \
        -C link-arg=-Wl,--emit-relocs -C llvm-args=-inline-cold-callsite-threshold=45 \
        -C symbol-mangling-version=v0
    d="$CARGO_TARGET_DIR/release"
    tag=$(find "$d/deps" -name 'block_join-*' -samefile "$d/block-join" -printf '%f\n')
    mkdir "$t/$units"
    cp "$d/deps/$tag".block_join.*.rcgu.o "$t/$units/"
done
