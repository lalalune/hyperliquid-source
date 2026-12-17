#!/bin/bash
# Build the three crate graphs that compile C or C++ with the logging wrapper. Offline, empty CARGO_HOME.
# usage: build.sh OUT   (OUT must not exist; run from the repository root)
set -eu
out=$(realpath -m "$1"); here=$(realpath "$(dirname "$0")"); mkdir "$out" "$out/bin"
for c in cc c++; do cp "$here/ccwrap.sh" "$out/bin/wrap-$c"; chmod +x "$out/bin/wrap-$c"; done
for crate in src/hl-node src/node115-db/rocksdb-checkpoint src/node115-risk-spot-keyed-refresh; do
  name=$(basename "$crate"); mkdir "$out/$name"
  CARGO_HOME=$(mktemp -d) NATIVE_DEPS=$out/$name CC=$out/bin/wrap-cc CXX=$out/bin/wrap-c++ CARGO_TARGET_DIR=$out/target-$name \
    cargo +1.95.0 build --release --offline --locked --manifest-path "$crate/Cargo.toml" 2>&1 | tail -2
done
