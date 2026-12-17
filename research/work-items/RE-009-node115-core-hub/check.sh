#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-core-hub
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/core-hub.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
bin=$(realpath -m "$CARGO_TARGET_DIR/release/core-hub")
dir=$(mktemp -d "${TMPDIR:-$CARGO_TARGET_DIR}/hub.XXXXXXXX")
trap 'rm -rf "$dir"' EXIT
rustc +1.95.0 -Vv
cargo +1.95.0 -V
unset RUSTC_WORKSPACE_WRAPPER
for profile in control weighted; do
    opts=()
    if [[ $profile == weighted ]]; then
        export PATH="$PWD/$p:$PATH" RUSTC_WORKSPACE_WRAPPER=weight.sh
    else
        opts+=(--control)
    fi
    echo "$profile"
    cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
    sha256sum < "$bin"
    mkdir "$dir/$profile"
    (cd "$dir/$profile" && HOME="$PWD" "$bin" "$PWD")
    python3 -B "$p/verify_core.py" "$bin" "${opts[@]}"
done
