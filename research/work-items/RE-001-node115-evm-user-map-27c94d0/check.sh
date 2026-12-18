#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-evm-user-map-27c94d0
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
rustc +1.95.0 -V
cargo +1.95.0 -V
python3 -c 'import elftools,platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
base=$(mktemp -d "$PWD/work/evm-user-map.XXXXXX")
for n in 1 2; do
    export CARGO_TARGET_DIR="$base/$n"
    echo "Build $n"
    (cd "$p" && cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu -j 5) > "$base/$n.log" 2>&1 || { tail -40 "$base/$n.log"; exit 1; }
    deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
    python3 "$p/compare.py" "$deps"
    python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify --rebuild "$deps"
    echo "Slice control $n"
    mkdir "$base/control$n"
    touch "$base/start$n"
    (cd "$p" && cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu -j 5 --features slice-control) > "$base/control$n.log" 2>&1 || { tail -40 "$base/control$n.log"; exit 1; }
    find "$deps" -name 'map_rows_bin-*.map_rows-*.rcgu.o.rcgu.o' -newer "$base/start$n" -exec ln -t "$base/control$n" {} +
    python3 "$p/compare.py" "$base/control$n" --slice-control
done
