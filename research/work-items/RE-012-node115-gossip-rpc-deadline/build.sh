#!/bin/bash
set -eu
p=$(dirname "$0")
out=${1:?fresh work directory}
mkdir "$out"
export CARGO_HOME="$PWD/$out/home"
for mode in direct short; do
    args=()
    if [ "$mode" = short ]; then args=(--features short); fi
    cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --target-dir "$out/target" \
        --release --lib --locked --offline -j1 "${args[@]}" -- -Ccodegen-units=1 --emit=obj
    set -- "$out"/target/release/deps/nested-*.o
    test "$#" = 1
    mv "$1" "$out/$mode.o"
done
