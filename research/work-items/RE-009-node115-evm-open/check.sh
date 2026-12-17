#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-evm-open
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/evm-open.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
export PATH="$PWD/$p:$PATH" RUSTC_WORKSPACE_WRAPPER=weight.sh
bin=$CARGO_TARGET_DIR/release/evm-open
dir=$(mktemp -d "${TMPDIR:-$CARGO_TARGET_DIR}/evm-open.XXXXXXXX")
trap 'rm -rf "$dir"' EXIT
rustc +1.95.0 -Vv
cargo +1.95.0 -V
for units in 4 8; do
    echo "evm-open with $units codegen units"
    cargo +1.95.0 build --locked --offline --release --manifest-path "$p/Cargo.toml" \
        --config "profile.release.package.evm-open.codegen-units=$units"
    sha256sum < "$bin"
    "$bin" "$dir/db$units"
    opts=()
    if (( units == 4 )); then opts+=(--control); fi
    python3 -B "$p/verify_evm.py" "$bin" "${opts[@]}"
done
