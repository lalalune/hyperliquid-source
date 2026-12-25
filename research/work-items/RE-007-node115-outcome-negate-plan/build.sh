#!/bin/bash
# build.sh OUT: OUT/objects gets the optimized objects of one offline build of harness/ (16 codegen units, ThinLTO).
# Plain rustc 1.95.0 and unmodified vendored crates; no other LLVM tool runs. Works on Linux x86-64 and, for the same target, on
# macOS. The objects are complete before the link, which is skipped (-Clinker=true). Nothing that is built is run.
set -euo pipefail
out=${1:?fresh directory}; here=$(cd "$(dirname "$0")" && pwd); root=$(cd "${HL_ROOT:-$here/../../..}" && pwd)
mkdir "$out"; out=$(cd "$out" && pwd); mkdir "$out/objects"; cp -R "$here/harness" "$out/harness"; cd "$out/harness"
t=x86_64-unknown-linux-gnu; A=$root/src/node115-risk-spot-hold-release/vendor; B=$root/src/node115-risk-spot-keyed-refresh/vendor
patch=(); add() { patch+=(--config "patch.crates-io.$1.path=\"$2\""); }
add indexmap "$A/indexmap-2.10.0"; add hashbrown "$A/hashbrown-0.15.4"; add equivalent "$A/equivalent-1.0.2"
add tikv-jemallocator "$B/tikv-jemallocator-0.6.0"; add tikv-jemalloc-sys "$(ls -d "$B"/tikv-jemalloc-sys-*)"
add libc "$root/src/net-utils/vendor/libc-0.2.191"; add cc "$root/src/node115-consensus/vendor/cc-1.12.0"
add shlex "$root/src/node115-consensus/vendor/shlex-2.0.1"; add find-msvc-tools "$root/src/node115-consensus/vendor/find-msvc-tools-0.1.16"
add paste "$root/src/node115-l1-block-number-precompile/vendor/paste-1.0.15"
rustc +1.95.0 -vV
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/t
# indexmap's path in the node's panic Locations; -Clinker=true: no link.
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 -Clinker=true --remap-path-prefix=$A/indexmap-2.10.0=/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap"
# jemalloc's C library is only linked, so its build script is skipped.
cargo +1.95.0 build --quiet ${LOCKED---locked} --offline --release --target $t "${patch[@]}" \
 --config "target.$t.jemalloc.rustc-link-lib=[\"c\"]" --config "target.$t.jemalloc.rustc-cfg=[\"prefixed\"]"
mv "$out/t/$t/release/deps"/oq-*.rcgu.o "$out/objects/"
[ -n "${LOCKED---locked}" ] || cp Cargo.lock "$here/harness/"
rm -rf "$out/t" "$out/harness"
