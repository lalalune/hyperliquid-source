#!/usr/bin/env bash
# From the repository root. Link the TCP roots for static inspection only.
set -euo pipefail
p=research/work-items/RE-012-i3911-b-raw-timeout
driver=research/work-items/RE-012-i3911-b-lz4-dictionary
mkdir -p work
out=$(mktemp -d "$PWD/work/raw-timeout.XXXXXX")
export CARGO_HOME="$out/home" CARGO_TARGET_DIR="$out/build" BLOCK_CASES="$out/blocks"
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$driver/Cargo.toml" -- \
    -Ccodegen-units=1 -Clink-arg=-Wl,--emit-relocs
python3 -B "$p/verify.py" "$CARGO_TARGET_DIR/release/heap-poll" > "$out/records.json"
# Re-linked after the RPC alert recovery. Keep the original result intact.
# Recheck the new linked addresses after the blocking receiver change.
(cd "$out" && sha256sum -c "$OLDPWD/$p/after-recv.sha256")
sha256sum "$out/records.json"
python3 -B "$driver/fixture.py" "$BLOCK_CASES"
cargo +1.95.0 test --offline --locked --release --manifest-path "$driver/Cargo.toml" -- --ignored
