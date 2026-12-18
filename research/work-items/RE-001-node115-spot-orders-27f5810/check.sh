#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-spot-orders-27f5810
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
rustc +1.95.0 -V
cargo +1.95.0 -V
python3 -c 'import elftools,platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
base=$(mktemp -d "$PWD/work/spot-orders.XXXXXX")
for n in 1 2; do
    export CARGO_TARGET_DIR="$base/$n"
    echo "Build $n"
    (cd "$p" && cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu -j 5) > "$base/$n.log" 2>&1 || { tail -40 "$base/$n.log"; exit 1; }
    deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
    python3 "$p/compare.py" "$deps"
    python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify --rebuild "$deps"
done
for n in 1 2; do
    export CARGO_TARGET_DIR="$base/builder$n"
    echo "Builder build $n"
    (cd "$p" && cargo +1.95.0 build --config profile.release.package.map_rows.codegen-units=4 --release --locked --offline --target x86_64-unknown-linux-gnu -j 5) > "$base/builder$n.log" 2>&1 || { tail -40 "$base/builder$n.log"; exit 1; }
    python3 "$p/builder.py" "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps" "$base/$n/x86_64-unknown-linux-gnu/release/deps"
done
for n in 1 2; do
    export CARGO_TARGET_DIR="$base/sort$n"
    echo "Sort build $n"
    (cd "$p" && cargo +1.95.0 build --config profile.release.package.map_rows.codegen-units=12 --release --locked --offline --target x86_64-unknown-linux-gnu -j 5) > "$base/sort$n.log" 2>&1 || { tail -40 "$base/sort$n.log"; exit 1; }
    python3 "$p/sort.py" "$base/builder$n/x86_64-unknown-linux-gnu/release/deps" "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
done
for n in 1 2; do
    export CARGO_TARGET_DIR="$base/quick$n"
    echo "Quicksort build $n"
    (cd "$p" && cargo +1.95.0 build --config profile.release.package.map_rows.codegen-units=7 --release --locked --offline --target x86_64-unknown-linux-gnu -j 5) > "$base/quick$n.log" 2>&1 || { tail -40 "$base/quick$n.log"; exit 1; }
    python3 "$p/quicksort.py" "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
done
