#!/bin/bash
# Emit relocatable objects only. Move each new object out before compiling the next variant.
set -eu
p=$(dirname "$0")
out=${1:?fresh work directory}
mkdir "$out"
for mode in direct wider poll; do
    args=()
    if [ "$mode" != direct ]; then args=(--features "$mode"); fi
    cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --target-dir "$out/target" \
        --release --lib --locked --offline -j4 "${args[@]}" -- -Ccodegen-units=1 --emit=obj
    for file in "$out"/target/release/deps/waiter-*.o; do
        mv "$file" "$out/$mode.o"
    done
    test -s "$out/$mode.o"
done
