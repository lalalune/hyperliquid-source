#!/usr/bin/env bash
set -euo pipefail
p="$(cd "$(dirname "$0")" && pwd)"
: "${OPENSSL_DIR:?extract the specified build headers and libraries first}"
: "${CARGO_TARGET_DIR:?choose a new, absolute target directory}"
export RUSTFLAGS=-Csave-temps OPENSSL_STATIC=0
cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$p/probe/Cargo.toml"
d="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
one() {
    local paths=("$d/lib$1-"*.rlib)
    [[ ${#paths[@]} == 1 ]]
    printf '%s' "${paths[0]}"
}
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 --crate-name tlsprobe --crate-type=bin \
    --out-dir "$CARGO_TARGET_DIR" --emit=link -Copt-level=3 -Coverflow-checks=yes -Cstrip=debuginfo -Csave-temps \
    -Clto=thin -Cllvm-args=-import-instr-limit=75 --extern openssl="$(one openssl)" --extern native_tls="$(one native_tls)" \
    --extern tikv_jemallocator="$(one tikv_jemallocator)" -Ldependency="$d" -Ldependency="$CARGO_TARGET_DIR/release/deps" \
    -Lnative="$OPENSSL_DIR/lib" "$p/probe/src/main.rs"
