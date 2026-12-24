#!/usr/bin/env bash
# build.sh DIR: build every root binary of builds.tsv (name, codegen units) into DIR/<name>. The post-LTO objects stay in DIR/<name>/release/deps.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; dir=$(cd "$1" && pwd)
while IFS=$'\t' read -r name units; do
  RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5 \
  CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units \
    cargo +1.95.0 build --release --offline --locked --manifest-path "$here/../RE-008-node115-open-order-json-writers/harness/Cargo.toml" --bin "$name" --target-dir "$dir/$name"
  find "$dir/$name" -name '*.bc' -delete
done < "$here/builds.tsv"
