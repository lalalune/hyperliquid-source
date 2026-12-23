#!/bin/bash
set -eu
out=${1:?fresh work directory}
mkdir "$out"
export CARGO_HOME="$PWD/$out/home" CARGO_TARGET_DIR="$PWD/$out/target"
for mode in reader timed standard; do
    feature=()
    profile=(-Cno-prepopulate-passes '-Cpasses=default<Os>,default<O3>')
    if [ "$mode" != reader ]; then feature=(--features expose_timed); fi
    if [ "$mode" = standard ]; then profile=(); fi
    cargo +1.95.0 rustc --manifest-path "$(dirname "$0")/Cargo.toml" --release --lib \
        --offline --locked -j4 "${feature[@]}" -- -Ccodegen-units=1 "${profile[@]}" --emit=obj
    set -- "$out"/target/release/deps/deadline_exchange-*.o
    test "$#" = 1
    mv "$1" "$out/$mode.o"
done
