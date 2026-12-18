#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-liquidate-map-27cba90
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
rustc +1.95.0 -V
cargo +1.95.0 -V
python3 -c 'import elftools,platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
base=${1:-$(mktemp -d "$PWD/work/liquidate-map.XXXXXX")}
for n in 1 2; do
    export CARGO_TARGET_DIR="$base/${p##*/}-$n"
    echo "Build $n"
    if [ "$#" = 0 ]; then
        (cd "$p"; cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu -j 5) >"$CARGO_TARGET_DIR.log" 2>&1 || { tail -30 "$CARGO_TARGET_DIR.log"; exit 1; }
    fi
    deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
    python3 "$p/liquidate.py" "$deps"
    python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify --rebuild "$deps"
done
