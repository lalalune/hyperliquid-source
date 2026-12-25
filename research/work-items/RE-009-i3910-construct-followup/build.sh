#!/usr/bin/env bash
# Run from the checkout root with offline Cargo inputs on Linux x86-64.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?new scratch directory}"
out=$(cd "$1" && pwd)
export CARGO_TARGET_DIR="$out/target" CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=1.95.0
unset CARGO_ENCODED_RUSTFLAGS
rustc -vV
cargo -V
work=research/work-items
python3 -B "$work/RE-009-i3910-router-reference/project.py" "$out/layout"
python3 -B "$work/RE-009-i3910-writer-reference/router.py" "$out/layout" stream
router="$out/layout/$work/RE-009-node115-storage-shard-router-byte-matches"
writer="$out/layout/$work/RE-009-node115-db-router-construction"
export RUSTFLAGS="-C save-temps --remap-path-prefix=$writer/base=base"
source="$router/db/src/db_hub.rs"
cp "$source" "$out/stream.rs"
for mode in locals stream pending; do
    cp "$out/stream.rs" "$source"
    python3 -B "$here/construct.py" "$source" "$mode"
    mkdir "$out/$mode"
    cp "$source" "$out/$mode/db_hub.rs"
    cargo build -q --offline --locked --release -j1 --manifest-path "$router/Cargo.toml" \
        >"$out/$mode/cargo.log" 2>&1 || { tail -40 "$out/$mode/cargo.log"; exit 1; }
    exe="$CARGO_TARGET_DIR/release/shard-router"
    prefix=$(find "$CARGO_TARGET_DIR/release/deps" -name 'shard_router-*' -type f -samefile "$exe")
    test -n "$prefix"
    mkdir "$out/$mode/objects"
    cp "$prefix".*.rcgu.o "$out/$mode/objects/"
    cp "$exe" "$out/$mode/shard-router"
    (cd "$out/$mode" && echo "$mode" && sha256sum db_hub.rs shard-router &&
        nm -SC shard-router | grep -E 'shard_router::(index|route)\b|drop_in_place<shard_router::Route')
done
