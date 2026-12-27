#!/bin/sh
# From the repository root on the integrated snapshot. The original node is data.
set -eu
p=research/work-items/RE-011-i3918-revm-lane-integration
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/sources.sha256"
sha256sum -c "$p/registrations.sha256"
python3 -B "$p/relocations.py"
python3 -B "$p/verify.py"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
export CARGO_HOME="$build/home" CARGO_TARGET_DIR="$build/target" CARGO_NET_OFFLINE=true
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
export RUSTUP_TOOLCHAIN=1.95.0
mkdir "$CARGO_HOME"
rustc +1.95.0 -vV
for name in evm evm-rpc hl-node; do
    manifest=src/$name/Cargo.toml
    cargo +1.95.0 metadata --offline --locked --format-version 1 --manifest-path "$manifest" >"$build/$name.json"
    cargo +1.95.0 tree --offline --locked --manifest-path "$manifest" --edges normal,no-proc-macro --prefix none --format '{p}' >"$build/$name.tree"
done
for name in evm evm-rpc; do
    cargo +1.95.0 test --offline --locked --manifest-path src/$name/Cargo.toml --no-fail-fast
done
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --no-fail-fast \
    --test evm_executor --test evm_block_seal --test evm_call_and_estimate_gas \
    --test evm_restart --test evm_blocks_and_rpc --test checkpoint_hyper_evm \
    --test evm_rpc_batch_duplicate_keys --test evm_rpc_earliest_tag --test evm_rpc_malformed_json \
    --test evm_rpc_synchronized_ops_w2 --test evm_rpc_tx_index_0x_prefix --test evm_simulation_context \
    --test s7_bridge_evm_rpc_integration
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib 'engine::read_precompiles::'
sh src/hl-node/collect-notices.sh "$build/notices"
wc -l "$build/notices/PACKAGES"
test ! -d "$CARGO_HOME/registry"
