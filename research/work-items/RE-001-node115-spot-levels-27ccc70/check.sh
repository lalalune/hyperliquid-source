#!/bin/bash
set -eu
spot=research/work-items/RE-001-node115-spot-levels-27ccc70
case "$1" in
    spot) p=$spot ;;
    perp) p=research/work-items/RE-001-node115-perp-levels-27dd7b0 ;;
    *) exit 2 ;;
esac
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
rustc +1.95.0 -V
cargo +1.95.0 -V
python3 -c 'import elftools,platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
base=${2:-$(mktemp -d "$PWD/work/level-map.XXXXXX")}
for n in 1 2; do
    export CARGO_TARGET_DIR="$base/${p##*/}-$n"
    echo "Build $n"
    if [ "$#" = 1 ]; then
        (cd "$p"; cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu -j 5) >"$CARGO_TARGET_DIR.log" 2>&1 || { tail -30 "$CARGO_TARGET_DIR.log"; exit 1; }
    fi
    deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
    python3 "$spot/levels.py" "$1" "$deps"
    python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify --rebuild "$deps"
done
