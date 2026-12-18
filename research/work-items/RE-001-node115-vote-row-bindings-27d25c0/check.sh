#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-vote-row-bindings-27d25c0
base=research/work-items/RE-008-alt-vote-trackers
out=${1:-$(mktemp -d "$PWD/work/rows.XXXXXX")}
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd "$base"; sha256sum -c MANIFEST.sha256)
rustc +1.95.0 -vV
cargo +1.95.0 -V
python3 -c 'import elftools, platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
for n in 1 2; do
    export CARGO_TARGET_DIR="$out/$n"
    if [ "$#" = 0 ]; then
        (cd "$base/harness"; cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu -j 4) >&2
    fi
    deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
    python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$base" --verify --rebuild "$deps"
    python3 -B "$p/verify.py" "$deps" >"$out/$n.log"
    if [ "$n" = 1 ]; then cat "$out/$n.log"; fi
done
cmp "$out/1.log" "$out/2.log"
echo 'Both replays agree.'
