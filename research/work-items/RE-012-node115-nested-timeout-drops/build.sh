#!/bin/bash
# Run from the repository root. Produce objects only.
set -eu
p=$(dirname "$0")
out=${1:?supply a fresh work directory}
mkdir "$out"
for mode in direct local; do
    args=()
    if [ "$mode" = local ]; then args=(--features local); fi
    cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --target-dir "$out/target" \
        --release --lib --locked --offline -j 4 "${args[@]}" -- -Ccodegen-units=1 --emit=obj
    for file in "$out"/target/release/deps/nested-*.o; do
        if [ "$mode" = local ] && cmp -s "$file" "$out/direct.o"; then continue; fi
        cp "$file" "$out/$mode.o"
    done
    test -s "$out/$mode.o"
done
