#!/usr/bin/env bash
# Keep the strict ordering predicate, allowing the derived comparison to inline.
set -euo pipefail
b=research/work-items/RE-001-node115-alt-vote-ordering
out=${1:?use a new directory below work/}
[[ $out == work/* && ! -e $out ]]
mkdir -p "$out/probe"
git archive 57a0c0064164676723a35b5166805a771190a822:"$b" Cargo.toml Cargo.lock rust-toolchain.toml base-types src | tar -x -C "$out/probe"
git apply --unidiff-zero --directory="$out/probe" "$(dirname "$0")/less.patch"
export CARGO_BUILD_JOBS=5 CARGO_TARGET_DIR="$PWD/$out"
export RUSTFLAGS='-Csymbol-mangling-version=v0 -Csave-temps'
cargo +1.95.0 build --offline --release --locked --bins --manifest-path "$out/probe/Cargo.toml"
