#!/usr/bin/env bash
# rebuild.sh OUT: the three builds this packet compares. Compile only; nothing is run.
set -eu
here=$(cd "$(dirname "$0")" && pwd); out=$(realpath -m "$1"); mkdir -p "$out"
set_user='walk_set::<CValidator>(std::hint::black_box(Default::default()));'
map_user='walk::<CValidator, Stake>(std::hint::black_box(Default::default()));'
bash "$here/build.sh" "$out/staking" json,io-drop-value "$map_user $set_user"
bash "$here/build.sh" "$out/full" full,json,io-drop-value "$set_user"
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked \
    -j "${JOBS:-4}" --features second --target-dir "$out/p05" \
    --manifest-path "$here/../RE-001-node115-vendored-p05-json-access/harness/Cargo.toml"
