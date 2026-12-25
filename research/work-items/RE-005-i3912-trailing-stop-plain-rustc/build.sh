#!/bin/bash
# build.sh OUT: OUT/objects gets the optimized objects of one offline build of the RE-010 serializer harness (binary `shared`,
# feature `separate-unit`, 4 codegen units) with model.patch. Plain rustc 1.95.0 and unmodified vendored crates; no LLVM tool runs.
# Works on Linux x86-64 and, for the same target, on macOS. The objects are complete before the link, which is skipped.
set -euo pipefail
out=${1:?fresh directory}; root=$(cd "$(dirname "$0")/../../.." && pwd); here=$root/research/work-items/RE-005-i3912-trailing-stop-plain-rustc
[ -d "$here" ] || here=$(cd "$(dirname "$0")" && pwd)
root=${HL_ROOT:-$root}; mkdir "$out"; out=$(cd "$out" && pwd)
m=node115-alt-trading-action-serialize; h=RE-010-alt-action-serializers; t=x86_64-unknown-linux-gnu
mkdir -p "$out/tree/src" "$out/tree/research/work-items/$h" "$out/objects"
for x in "$root"/src/*; do [ "${x##*/}" = $m ] || ln -s "$x" "$out/tree/src/"; done
ln -s "$root/research/work-items/RE-012-node115-tuple-line-writers" "$out/tree/research/work-items/"
cp -R "$root/src/$m" "$out/tree/src/$m"; cp -R "$root/research/work-items/$h/harness" "$out/tree/research/work-items/$h/harness"
patch -s --fuzz=0 -p1 -d "$out/tree/src/$m" < "$here/model.patch"
rustc +1.95.0 -vV
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 CARGO_TARGET_DIR=$out/t RUSTFLAGS="-Csave-temps -Clinker=true -Awarnings"
cd "$out/tree/research/work-items/$h/harness"
# jemalloc's C library is only linked, so its build script is skipped.
cargo +1.95.0 build --quiet --locked --offline --release --target $t --bin shared --features separate-unit \
 --config "target.$t.jemalloc.rustc-link-lib=[\"c\"]" --config "target.$t.jemalloc.rustc-cfg=[\"prefixed\"]"
mv "$out/t/$t/release/deps"/shared-*.rcgu.o "$out/objects/"
rm -rf "$out/t" "$out/tree"
