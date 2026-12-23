#!/usr/bin/env bash
# build.sh OUT UNITS [FEATURE]: build the harness with ThinLTO and UNITS codegen units and leave its objects in OUT/objects
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd)
rm -rf "$out/src" "$out/objects"; cp -r "$here/harness" "$out/src"; cd "$out/src"
reg=$(dirname "$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/rmp-serde-1.3.0 | head -1)")
cp -r "$reg/rmp-serde-1.3.0" rmp-serde; chmod -R u+w rmp-serde; rm -f rmp-serde/Cargo.lock rmp-serde/.cargo-ok
cp -r "$here/../../../src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0" impl-serde
sed -i '/^\[dev-dependencies/,/^$/d; /^\[\[bench/,/^$/d' impl-serde/Cargo.toml
# the one change to the published crate: inline the constructor of the length-less buffer, on its own source line
sed -i 's/^    fn from(se: &Serializer<W, C>) -> Self {$/    #[inline(always)] fn from(se: \&Serializer<W, C>) -> Self {/' rmp-serde/src/encode.rs
[ "$(grep -c 'inline(always)\] fn from' rmp-serde/src/encode.rs)" = 1 ]
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target" RUSTFLAGS="-C save-temps --cap-lints allow" \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$2" cargo +1.95.0 build --release --offline ${LOCKED---locked} -j4 --features "${3:+app/$3}"
mkdir "$out/objects"; mv "$out"/target/release/deps/*.rcgu.o "$out/objects/"
rm -rf "$out/target"
