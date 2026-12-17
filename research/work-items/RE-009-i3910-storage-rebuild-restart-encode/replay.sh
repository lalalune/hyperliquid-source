#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-storage-rebuild-restart-encode
out=work/worker06/restart-encode
mkdir -p "$out"
python3 -B "$p/static.py"
rustc --version
objdump --version | head -1
python3 -c 'import capstone; print("capstone",capstone.__version__)'
for mode in debug release; do
 flags=()
 if [[ $mode == release ]]; then flags=(-C opt-level=3 -C overflow-checks=yes); fi
 rustc --crate-name node115_block_handle_codec --edition=2021 --crate-type rlib "${flags[@]}" src/node115-block-handle-codec/src/lib.rs -o "$out/libnode115_block_handle_codec.rlib"
 rustc --edition=2024 --test "${flags[@]}" "$p/checks.rs" --extern node115_block_handle_codec="$out/libnode115_block_handle_codec.rlib" -o "$out/tests-$mode"
 "$out/tests-$mode"
done
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/worker06/db-target" cargo test --offline --locked --manifest-path src/node115-db/Cargo.toml --lib --test sst_index_value --test sst_restart_block
python3 -B "$p/mutations.py"
rustfmt --check --edition 2024 src/node115-db/src/block_reader/restart_encode.rs "$p/checks.rs"
git diff --check
