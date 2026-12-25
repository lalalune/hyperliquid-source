#!/usr/bin/env bash
# build.sh OUT: the state harness of RE-002-node115-state-sequence-writers with 6 units and the published rmp-serde 1.3.0 (its switch PLAIN_RMP_SERDE).
# First compares the copy of rmp-serde that the build takes with the published archive. Offline; nothing built is run. About half a minute.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd)
sum=52e599a477cf9840e92f2cde9a7189e67b42c57532749bf90aea6ec10facd4db  # as in the lock files of this repository
cargo=${CARGO_HOME:-$HOME/.cargo}; src=$(ls -d "$cargo"/registry/src/*/rmp-serde-1.3.0 | head -1); crate=$(ls "$cargo"/registry/cache/*/rmp-serde-1.3.0.crate | head -1)
echo "$sum  $crate" | sha256sum -c --quiet
rm -rf "$out/archive"; mkdir "$out/archive"; tar -xzf "$crate" -C "$out/archive"; diff -r -x .cargo-ok "$out/archive/rmp-serde-1.3.0" "$src"; echo "rmp-serde 1.3.0 equals its published archive"
PLAIN_RMP_SERDE=1 bash "$here/../RE-002-node115-state-sequence-writers/build.sh" "$out/build" state 6
diff -r -x .cargo-ok -x Cargo.lock "$out/archive/rmp-serde-1.3.0" "$out/build/src/rmp-serde"; echo "the compiled copy has no edit"
