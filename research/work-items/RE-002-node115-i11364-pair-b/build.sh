#!/bin/sh
# Run from the repository root. Only write below this packet's scratch directory.
set -eu
export TMPDIR="$PWD/work/i11364-pair-b"
mkdir -p "$TMPDIR"
out=$(mktemp -d "$TMPDIR/replay.XXXXXXXX")
export CARGO_HOME="$out/cargo" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export RUSTFLAGS='-C save-temps --cap-lints allow -C linker=/usr/bin/true'
export CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OPT_LEVEL=3 CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
cd research/work-items/RE-010-i3919-exchange-begin-block-l1map-collect/probe
for n in 16 4; do
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n CARGO_TARGET_DIR="$out/test$n"
    cargo +1.95.0 build -j1 --release --offline --locked --target x86_64-unknown-linux-gnu --quiet
done
printf '%s\n' "$out"
