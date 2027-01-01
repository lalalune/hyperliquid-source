#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=research/work-items/RE-001-node115-untriggered-map-27ffea0
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
export CARGO_INCREMENTAL=0
for n in "${@:2}";do
 out=$1/o$n
 mkdir -p "$out"
 taskset -c 0-4 cargo +1.95.0 build -j5 --offline --release --locked --target x86_64-unknown-linux-gnu --manifest-path "$p/Cargo.toml" --target-dir "$1" --config profile.release.package.map_rows.codegen-units=$n >"$1/l$n" 2>&1
 find "$1/x86_64-unknown-linux-gnu/release/deps" -name 'map_rows_bin-*.map_rows-*.rcgu.o.rcgu.o' -newer "$out" -exec ln -t "$out" {} +
done
