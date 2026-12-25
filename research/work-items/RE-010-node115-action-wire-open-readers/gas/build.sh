#!/bin/bash
# build.sh OUT: OUT/objects gets the optimized objects of one offline build of harness/ (16 codegen units, ThinLTO).
# Plain rustc 1.95.0 and unmodified vendored crates; no other LLVM tool runs. Works on Linux x86-64 and, for the same target, on
# macOS. The objects are complete before the link, which is skipped (-Clinker=true). Nothing that is built is run.
set -euo pipefail
out=${1:?fresh directory}; here=$(cd "$(dirname "$0")" && pwd); root=$(cd "${HL_ROOT:-$here/../../../..}" && pwd)
mkdir "$out"; out=$(cd "$out" && pwd); mkdir "$out/objects"; cp -R "$here/harness" "$out/harness"; cd "$out/harness"
t=x86_64-unknown-linux-gnu; A=$root/src/node-runtime/vendor; patch=()
for c in serde-1.0.229 serde_core-1.0.229 serde_derive-1.0.229 syn-3.0.10 quote-1.0.47 proc-macro2-1.0.107 unicode-ident-1.0.27 itoa-1.0.19 memchr-2.8.3 zmij-1.0.23; do
 patch+=(--config "patch.crates-io.${c%-*}.path=\"$A/$c\""); done
patch+=(--config "patch.crates-io.serde_json.path=\"$root/src/global-constants/vendor/serde_json-1.0.152\"")
rustc +1.95.0 -vV
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/t RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 -Clinker=true -Awarnings"
cargo +1.95.0 build --quiet ${LOCKED---locked} --offline --release --target $t "${patch[@]}"
mv "$out/t/$t/release/deps"/family_b_bin-*.rcgu.o "$out/objects/"
[ -n "${LOCKED---locked}" ] || cp Cargo.lock "$here/harness/"
rm -rf "$out/t" "$out/harness"
