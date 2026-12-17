#!/usr/bin/env bash
set -euo pipefail
p="$(cd "$(dirname "$0")" && pwd)"
: "${OPENSSL_DIR:?use the same headers as the OpenSSL error probe}"
: "${CARGO_TARGET_DIR:?build the adjacent OpenSSL error probe first}"
: "${IO_DIR:?choose a fresh object output directory}"
d="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
one() {
    local paths=("$d/lib$1-"*.rlib)
    [[ ${#paths[@]} == 1 ]]
    printf '%s' "${paths[0]}"
}
mkdir -p "$IO_DIR"
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 --crate-name tlsprobe --crate-type=bin \
    --out-dir "$IO_DIR" --emit=link -Copt-level=3 -Coverflow-checks=yes -Cstrip=debuginfo -Csave-temps \
    -Clto=thin -Cllvm-args=-import-instr-limit=100 --extern openssl="$(one openssl)" --extern native_tls="$(one native_tls)" \
    --extern tikv_jemallocator="$(one tikv_jemallocator)" -Ldependency="$d" -Ldependency="$CARGO_TARGET_DIR/release/deps" \
    -Lnative="$OPENSSL_DIR/lib" "$p/probe.rs"
