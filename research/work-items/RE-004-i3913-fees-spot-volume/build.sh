#!/bin/bash
# build.sh OUT: compile the harness with rustc 1.95.0, offline, from the vendored crates, and copy its ELF objects to
# OUT/spot. The build directory goes to OUT/t. Nothing from the node is used, linked or run.
set -eu
H=$(cd "$(dirname "$0")" && pwd); O=$(mkdir -p "$1" && cd "$1" && pwd); X=x86_64-unknown-linux-gnu
rustc +1.95.0 --version
(cd "$H/harness" && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$O/t" cargo +1.95.0 rustc --quiet --release --offline --locked -j3 --target $X -- \
    -Csave-temps -Clinker=true -Awarnings)
rm -rf "$O/spot"; mkdir -p "$O/spot"
for f in "$O/t/$X/release/deps"/fees_spot_volume*.rcgu.o; do  # save-temps also leaves LLVM bitcode under the suffix .o
    if [ "$(head -c 4 "$f" | tail -c 3)" = ELF ]; then cp "$f" "$O/spot/"; fi
done
echo "built spot"
