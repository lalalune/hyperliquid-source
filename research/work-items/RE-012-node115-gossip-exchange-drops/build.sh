#!/bin/bash
set -eu
out=${1:?supply a fresh work directory}
mkdir "$out" "$out/eight"
export CARGO_HOME="$PWD/$out/home" CARGO_TARGET_DIR="$PWD/$out/target"
for units in 1 8; do
    dir=$out
    options=()
    if [ "$units" = 8 ]; then
        dir=$out/eight
        options=(-Cmetadata=xunits8)
    fi
    for mode in direct wider; do
        args=()
        if [ "$mode" = wider ]; then args=(--features wider); fi
        cargo +1.95.0 rustc --manifest-path "$(dirname "$0")/Cargo.toml" --release \
            --offline --locked -j 4 "${args[@]}" -- "${options[@]}" -Ccodegen-units="$units" -Csave-temps
        matches=()
        for f in "$out"/target/release/deps/deadline_exchange-*.deadline_exchange.*cgu.0.rcgu.o; do
            if [ "$units" = 8 ] && [ ! -e "${f%0.rcgu.o}7.rcgu.o" ]; then continue; fi
            if [ "$mode" = wider ] && cmp -s "$dir/direct.o" "$f"; then continue; fi
            matches+=("$f")
        done
        test "${#matches[@]}" = 1
        cp "${matches[0]}" "$dir/$mode.o"
    done
done
