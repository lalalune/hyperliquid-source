#!/usr/bin/env bash
# Build only. No linking or node execution.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base="$here/../RE-005-i3912-register-asset2-content"
mkdir "$1"
out=$(cd "$1" && pwd)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$out/target}" CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1
export RUSTFLAGS="-Csymbol-mangling-version=v0"
cargo +1.95.0 rustc --manifest-path "$base/Cargo.toml" --release --offline --locked -j1 \
    -- -Csave-temps -Clinker=true > "$out/deps.log" 2>&1 || { tail -30 "$out/deps.log"; exit 1; }
deps="$CARGO_TARGET_DIR/release/deps"
args=()
for name in earlier serde serde_json rmp_serde tikv_jemallocator; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1 && test -f "${libs[0]}" || exit 1
    args+=(--extern "$name=${libs[0]}")
done
python3 -B "$here/prepare.py" "$out"
for fmt in json rmp; do
    src="$out/$fmt"
    mkdir "$src/objects"
    (cd "$src" && rustc +1.95.0 --crate-name rareq --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
        -Clto=thin -Ccodegen-units=3 -Csymbol-mangling-version=v0 -Clinker=true -Csave-temps \
        -L "dependency=$deps" "${args[@]}" --out-dir . main.rs)
    for path in "$src"/rareq.*.rcgu.o; do
        if [[ $path != *no-opt* ]]; then mv "$path" "$src/objects/"; fi
    done
done
