#!/usr/bin/env bash
set -eu
export RUSTFLAGS="-Csymbol-mangling-version=v0"
extra=()
case "${2:-match}" in
    match) extra=(-Cllvm-args=-inline-threshold=300) ;;
    default) ;;
    *) exit 1 ;;
esac
cargo +1.95.0 rustc --manifest-path "$(dirname "$0")/Cargo.toml" --release \
    --offline --locked -j5 --target x86_64-unknown-linux-gnu --target-dir "$1" \
    -- -Csave-temps -Ccodegen-units=16 "${extra[@]}"
