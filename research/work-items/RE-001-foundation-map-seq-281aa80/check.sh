#!/bin/bash
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --replay ]; }; then
    echo "usage: $0 <arg1> [--replay]" >&2
    exit 2
fi
p=research/work-items/RE-001-foundation-map-seq-281aa80
base=$1
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import elftools, platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
for n in 1 2; do
    echo "Build $n"
    for src in spot-pmr-27dc7f0 locus-sets-27d7d30 mempool-map-27cb670; do
        key=${src%%-*}
        export CARGO_TARGET_DIR="$PWD/$base/$key$n"
        if [ "${2:-}" != --replay ]; then
            (cd "research/work-items/RE-001-node115-$src"
             cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu -j 5)
        fi
        deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
        (cd "$deps"; sha256sum map_rows_bin-*.map_rows-*.rcgu.o.rcgu.o) >"$CARGO_TARGET_DIR.hashes"
        if [ "$n" = 2 ]; then
            cmp "$base/${key}1.hashes" "$CARGO_TARGET_DIR.hashes"
        fi
        sha256sum "$CARGO_TARGET_DIR.hashes" | cut -d' ' -f1
    done
    if [ "${2:-}" != --replay ]; then
        bash "$p/annotation.sh" "$base" "$n"
    fi
    for units in 3 5 3-map 5-rows; do
        out="$base/annotation$n-$units"
        (cd "$out"; sha256sum annotation.annotation*.rcgu.o) >"$out.hashes"
        if [ "$n" = 2 ]; then
            cmp "$base/annotation1-$units.hashes" "$out.hashes"
        fi
        sha256sum "$out.hashes" | cut -d' ' -f1
    done
    python3 -B "$p/sequence.py" "$base" "$n"
    python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
done
