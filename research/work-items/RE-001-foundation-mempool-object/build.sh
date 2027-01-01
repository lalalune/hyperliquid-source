#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=research/work-items/RE-001-node115-mempool-map-27cb670
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0'
mkdir "$1"
for n in "${@:2}"; do
    mkdir "$1/o$n"
    taskset -c 0-4 cargo +1.95.0 build --manifest-path "$p/Cargo.toml" --target-dir "$1" \
        --release --locked --offline --target x86_64-unknown-linux-gnu \
        --config profile.release.package.map_rows.codegen-units="$n"
    find "$1/x86_64-unknown-linux-gnu/release/deps" -name 'map_rows_bin-*.map_rows-*.rcgu.o.rcgu.o' \
        -newer "$1/o$n" -exec ln -t "$1/o$n" {} +
done
