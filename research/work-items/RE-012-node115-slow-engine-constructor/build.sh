#!/bin/bash
set -eu
out=${1:?fresh work directory}
mkdir "$out"
export CARGO_HOME="$PWD/$out/home" CARGO_TARGET_DIR="$PWD/$out/target"
for mode in seed plain; do
    args=()
    if [ "$mode" = plain ]; then args=(--features plain); fi
    cargo +1.95.0 rustc --manifest-path "$(dirname "$0")/Cargo.toml" --release --lib \
        --offline --locked -j1 "${args[@]}" -- --emit=obj
    set -- "$out"/target/release/deps/slow_engine-*.o
    test "$#" = 1
    mv "$1" "$out/$mode.o"
done
