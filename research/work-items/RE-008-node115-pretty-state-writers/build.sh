#!/usr/bin/env bash
# build.sh DIR: build the harness with three codegen-unit counts. DIR/units-N/release/deps keeps the post-LTO objects.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; dir=$(cd "$1" && pwd)
one() { # units, binary
  RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$1 \
    cargo +1.95.0 build --release --offline --locked --manifest-path "$here/harness/Cargo.toml" --target-dir "$dir/units-$1" "${@:2}"
  rm -f "$dir/units-$1"/release/deps/*.bc
}
one 3 --bin psw_rows
one 4 --bin pretty_state_writers
one 5 --bin psw_rows --bin psw_sets
