#!/usr/bin/env bash
# From the repository root. Reuse the locked task census graph.
set -euo pipefail
td=research/work-items/RE-002-node115-deps-wave-tasks
out=$(realpath -m "$1")
export CARGO_TARGET_DIR="$out" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export RUSTFLAGS="--remap-path-prefix=$PWD=/src"
rustc +1.95.0 -vV
sha256sum "$td"/Cargo.{toml,lock} "$td"/src/*.rs "$td"/jem/Cargo.toml   research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 cargo +1.95.0 build --release --lib --offline --locked   --manifest-path "$td/Cargo.toml" --config 'profile.release.package.tokio.codegen-units=2'
(cd "$out/release/deps"; sha256sum lib{tokio,bytes,jem_abi}-*.rlib)
