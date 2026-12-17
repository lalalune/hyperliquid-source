#!/usr/bin/env bash
# Run from the repository root with a fresh directory under work/.
set -euo pipefail
export CARGO_TARGET_DIR="${1:?output directory required}"
export CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
export CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
cargo +1.95.0 build --release --offline --locked --manifest-path src/net-utils/Cargo.toml --features async-tcp
deps=$CARGO_TARGET_DIR/release/deps
tokio=("$deps"/libtokio-*.rlib)
test "${#tokio[@]}" = 1
for mode in inline separate; do
    flags=()
    if [[ $mode == separate ]]; then flags+=(--cfg separate); fi
    for variant in candidate control; do
        if [[ $variant == control ]]; then flags+=(--cfg control); fi
        out=$CARGO_TARGET_DIR/$mode-$variant
        mkdir -p "$out"
        rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=true \
            -Ccodegen-units=4 -Clto=thin --emit=obj --out-dir "$out" \
            -Ldependency="$deps" --extern "tokio=${tokio[0]}" "${flags[@]}" \
            "$(dirname "$0")/timer.rs"
    done
done
