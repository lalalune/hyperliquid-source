#!/bin/sh
# Build the probe into a new directory: sh build.sh OUT (run from the repository root).
# Step 1 builds the net_utils reconstruction of RE-012-node115-client-write-poll-partial (its own build.sh);
# step 2 compiles client.rs to objects against that rlib (8 codegen units, as in
# RE-002-node115-tokio-optional-stream-link/build.sh). Prints the object directory.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
sh "$here/../RE-012-node115-client-write-poll-partial/build.sh" "$out/t" >&2
d="$out/t/release/deps"
net=$(ls "$d"/libnet_utils-*.rlib)
alloc=$(ls "$d"/libtikv_jemallocator-*.rlib)
mkdir -p "$out/o"
rustc +1.95.0 --edition=2024 -Ccodegen-units=8 -Copt-level=3 -Coverflow-checks=yes \
    --extern "tikv_jemallocator=$alloc" --extern "net_utils=$net" \
    -L "dependency=$d" --emit=obj --out-dir "$out/o" "$here/client.rs"
echo "$out/o"
