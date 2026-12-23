#!/usr/bin/env bash
# Linux/amd64. No node binary or exported target records are build inputs.
set -euo pipefail
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
p=research/work-items/RE-006-i3915-pointers
out=${1:?supply a fresh directory under work}
mkdir "$out"
rustc -vV
cargo -V
for n in state wire; do
    args=(--offline --release --locked --lib --manifest-path "$p/$n/Cargo.toml" --target-dir "$out/$n")
    cargo rustc "${args[@]}" -- --emit=obj
    cargo test "${args[@]}" -- --nocapture --test-threads=1
    cp "$out/$n"/release/deps/ob_"$n"_metadata-*.o "$out/$n.o"
done
mkdir "$out/maps"
rustc --edition 2021 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie \
    -C "llvm-args=--inline-threshold=0 --inlinehint-threshold=0" -C save-temps=y \
    -C codegen-units=2 -C lto=off --out-dir "$out/maps" "$p/multi.rs"
for i in 0 1; do
    cp "$out/maps"/multi.*-cgu."$i".rcgu.o "$out/maps$i.o"
done
(cd "$out" && sha256sum state.o wire.o maps0.o maps1.o)
