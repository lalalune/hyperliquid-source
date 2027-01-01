#!/bin/bash
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --replay ]; }; then
    echo "usage: $0 <arg1> [--replay]" >&2
    exit 2
fi
p=research/work-items/RE-001-foundation-spot-bytes-28199c0
src=research/work-items/RE-001-node115-spot-levels-27ccc70
base=$1
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import elftools, platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
python3 -c 'import capstone; print("capstone", capstone.__version__)'
for n in 1 2; do
    export CARGO_TARGET_DIR="$PWD/$base$n"
    echo "Build $n"
    if [ "${2:-}" != --replay ]; then
        (cd "$src"; cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu -j 5)
    fi
    deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
    python3 -B "$p/compare_spot.py" "$deps"
    python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify --rebuild "$deps"
done
