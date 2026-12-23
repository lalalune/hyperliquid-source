#!/bin/sh
# Build the harness into a new directory: sh build.sh OUT (run from the repository root).
# cpufeatures 0.2.12 is not in a default cargo cache, so a scratch CARGO_HOME links the cached crates and the
# original crates.io archive kept in RE-002-node115-sha2-dispatch-link.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
cache=index.crates.io-1949cf8c6b5b557f
original=${CARGO_HOME:-$HOME/.cargo}
export CARGO_HOME="$out/cargo"
mkdir -p "$CARGO_HOME/registry/cache/$cache"
[ -e "$CARGO_HOME/registry/index" ] || ln -s "$original/registry/index" "$CARGO_HOME/registry/index"
for f in "$original/registry/cache/$cache"/*.crate; do
  [ -e "$CARGO_HOME/registry/cache/$cache/$(basename "$f")" ] || ln -s "$f" "$CARGO_HOME/registry/cache/$cache/"
done
cp "$root/research/work-items/RE-002-node115-sha2-dispatch-link/cpufeatures-0.2.12.crate" "$CARGO_HOME/registry/cache/$cache/"
cd "$here/harness"
RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/t" cargo +1.95.0 build --release --locked --offline
echo "$out/t/release/deps"
