#!/usr/bin/env bash
# Build probe/ (crate signed_tx_probe: drop glue of alloy_consensus::Signed<EthereumTypedTransaction<TxEip4844>>, with a
# Signed<EthereumTypedTransaction<TxEip4844Variant>> user and four part-drop users; 16 codegen units, ThinLTO, overflow checks,
# jemalloc, bytes 1.11.1) into OUT. The compared objects are OUT/release/deps/signed_tx_probe-*.rcgu.o.rcgu.o.
# All crates come from path patches in probe/Cargo.toml (offline).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 \
    cargo +1.95.0 build --release --offline --locked --manifest-path "$here/probe/Cargo.toml" --target-dir "$1"
