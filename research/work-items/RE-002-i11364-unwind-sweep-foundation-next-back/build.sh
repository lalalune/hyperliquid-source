#!/usr/bin/env bash
# RE-001 #3906 / RE-002 #11364. Compile the integrated base iterator without running the probe.
cd "$(git rev-parse --show-toplevel)" || exit 1
set -eu
mkdir -p work
out=$(mktemp -d "$PWD/work/next-back.XXXXXXXX")
echo "$out"
pkg=src/node115-base
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-next-back
CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo +1.95.0 build --release --offline --locked --manifest-path "$pkg/Cargo.toml" --target-dir "$out" -j4
rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=3 -Clto=thin -Csymbol-mangling-version=v0 --emit=obj --out-dir "$out" -L dependency="$out/release/deps" --extern node115_base="$out/release/libnode115_base.rlib" "$p/probe.rs"
python3 -B "$p/replay.py" --objects "$out" "$@"
