#!/usr/bin/env bash
# build.sh OUT DEPS [DRIVER]: offline, locked cargo ThinLTO build of harness/ with DRIVER (default driver.rs) as
# src/main.rs, run from the repository root. DEPS is the cargo target directory (kept between runs); the
# post-ThinLTO objects of the harness crate are copied to OUT. rustc 1.95.0, release profile of harness/Cargo.toml
# (opt-level 3, overflow checks, thin LTO, default 16 codegen units), CARGO_INCREMENTAL=0. Nothing is run.
# DIAG_RUSTFLAGS (empty in the recipe) is only for diag.py.
set -euo pipefail
out=${1:?new object directory}
deps=${2:?cargo target directory}
p=$(realpath "$(dirname "$0")")
src=$(realpath "${3:-$p/driver.rs}")
rm -rf "$out" && mkdir -p "$out/crate/src"
cp "$p/harness/Cargo.toml" "$p/harness/Cargo.lock" "$out/crate/"
cp "$src" "$out/crate/src/main.rs"
mkdir -p "$deps"
rm -rf "$deps"/release/deps/user_result-* "$deps"/release/user_result*
(cd "$out/crate" && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$deps" RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 ${DIAG_RUSTFLAGS:-}" \
    cargo +1.95.0 build --release --offline --locked -q)
for f in "$deps"/release/deps/user_result-*.rcgu.o; do
    case "$f" in *no-opt*|*.lto.*) ;; *) cp "$f" "$out/" ;; esac
done
rm -rf "$out/crate"
