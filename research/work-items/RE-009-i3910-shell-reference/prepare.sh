#!/usr/bin/env bash
# From the repository root. Resolve the licensed Rust dependencies in scratch.
set -euo pipefail
repo=$PWD
s=$repo/research/work-items
mkdir "$1"
d=$(cd "$1" && pwd)
export CARGO_BUILD_JOBS=1 RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true
rustc -Vv
cargo -V
export CARGO_TARGET_DIR="$d/gen/target"
cargo build --manifest-path "$s/RE-001-node115-foundation-registration-retry/Cargo.toml" --locked --offline --release -j1
flags=(-Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Awarnings --crate-type rlib --out-dir "$d")
rustc --edition=2018 --crate-name anyhow --cfg std_backtrace --cfg 'feature="std"' --cfg 'feature="default"' \
    "$repo/src/node115-base/vendor/anyhow-1.0.86/src/lib.rs" "${flags[@]}"
rustc --edition=2015 --crate-name shlex --cfg 'feature="std"' --cfg 'feature="default"' \
    "$repo/src/node115-db/vendor/shlex-1.3.0/src/lib.rs" "${flags[@]}"
rustc --edition=2021 --crate-name jem_shim "$s/RE-009-i3910-storage-dec24-shell-files/harness/jem_shim.rs" "${flags[@]}"
