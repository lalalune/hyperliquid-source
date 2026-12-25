#!/usr/bin/env bash
# MIT. Runs only the synthetic request builder tests. Reuse a build.sh output directory.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$1" && pwd)
mkdir "$out/behavior"
cp -R "$here"/harness/{Cargo.toml,Cargo.lock,src} "$out/behavior/"
cd "$out/behavior"
cat "$here/behavior.rs" >> src/main.rs
export CARGO_TARGET_DIR="$out/target" CARGO_INCREMENTAL=0 RUSTC_BOOTSTRAP=1
export RUSTFLAGS='' CARGO_TERM_COLOR=never
cargo +1.95.0 test --offline --locked --release --bin evm_rpc_request_fields -- --test-threads=1
