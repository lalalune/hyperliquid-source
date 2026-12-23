#!/usr/bin/env bash
# build.sh OUT MODE UNITS: build the harness of RE-002-node115-state-sequence-writers with the patches of its packets -b and -c,
# plus OrderCore<SpotMarket> next to OrderCore<PerpMarket> in the saved list (unless NO_SPOT=1),
# with ThinLTO and UNITS codegen units, and leave its objects in OUT/objects
#   all      every state record is saved
#   trade    only the records of the features r-book, r-spot, r-exch and r-trackers
set -eu
here=$(cd "$(dirname "$0")" && pwd); items=$(dirname "$here"); c="$items/RE-002-node115-state-sequence-writers-c"; root=$(cd "$items/../.." && pwd)
mkdir -p "$1"; out=$(cd "$1" && pwd); rm -rf "$out/src" "$out/objects"
case $2 in all) flags="" ;; trade) flags="--no-default-features --features r-book,r-spot,r-exch,r-trackers" ;; *) echo "unknown mode $2" >&2; exit 2 ;; esac
cp -r "$items/RE-002-node115-state-sequence-writers/harness" "$out/src"; cd "$out/src"
patch -s -p1 < "$items/RE-002-node115-state-sequence-writers-b/harness.patch"
[ -n "${NO_PATCH:-}" ] || patch -s -p1 < "$c/harness.patch"
[ -n "${NO_SPOT:-}" ] || sed -i "s/all::<Again<OrderCore<PerpMarket>>>();/all::<Again<OrderCore<PerpMarket>>>(); all::<OrderCore<SpotMarket>>(); all::<Again<OrderCore<SpotMarket>>>();/" l/src/book.rs
grep -q "all::<OrderCore<SpotMarket>>" l/src/book.rs || [ -n "${NO_SPOT:-}" ]
reg=$(dirname "$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/rmp-serde-1.3.0 | head -1)")
cp -r "$reg/rmp-serde-1.3.0" rmp-serde; chmod -R u+w rmp-serde; rm -f rmp-serde/Cargo.lock rmp-serde/.cargo-ok
# the one change to the published crate, as in the other two packets: inline the constructor of the length-less buffer
sed -i 's/^    fn from(se: &Serializer<W, C>) -> Self {$/    #[inline(always)] fn from(se: \&Serializer<W, C>) -> Self {/' rmp-serde/src/encode.rs
sed -i -E "s#\"(\.\./)+(src/)#\"$root/\2#; s#\"(\.\./)+(RE-)#\"$items/\2#; s#^rmp-serde = \{ path = .*#rmp-serde = { path = \"rmp-serde\" }#" Cargo.toml */Cargo.toml
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target" RUSTFLAGS="-C save-temps --cap-lints allow" \
    cargo +1.95.0 build --release --offline -j"${JOBS:-4}" --config "profile.release.package.trading_state_encoders.codegen-units=$3" \
    -p trading_state_encoders $flags
mkdir "$out/objects"; mv "$out"/target/release/deps/trading_state_encoders_one-*.rcgu.o "$out/objects/"
rm -rf "$out/target"
