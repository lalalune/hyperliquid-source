#!/bin/sh
set -eu
export CARGO_BUILD_JOBS=1
export CARGO_INCREMENTAL=0
export RUSTFLAGS='-C save-temps --cap-lints allow'
out=${1:?supply a new ignored build directory}
mkdir -p "$out"
out=$(cd "$out" && pwd)
for units in 16 1 8; do
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units
    for name in 172 123; do
      printf '%s@%s\n' "$name" "$units"
      case "$name" in
        123) crate=RE-012-i3927-node-runtime-first-party-logic-wave9/harness;;
        172) crate=RE-009-i3910-a-snapshot-vectors;;
        *) exit 64;;
      esac
      CARGO_TARGET_DIR="$out/$units/$name" cargo +1.95.0 \
        --config 'target.x86_64-unknown-linux-gnu.linker="/usr/bin/true"' \
        --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=[]' \
        --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' \
        build --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "research/work-items/$crate/Cargo.toml"
    done
done
