#!/usr/bin/env bash
# build.sh OUT MODE UNITS: build one harness with ThinLTO and UNITS codegen units and leave its objects in OUT/objects
#   state       harness/ of this packet, every state type saved through one function
#   exchange    the same with the exchange record of spot.rs (feature r-spot)
#   agents      harness of RE-001-node115-agent-rmp-sequences with agents/*.rs of this packet
#   records     harness of RE-002-node115-trading-state-encoders, unchanged
#   counters    the same with its feature counters-module
set -eu
here=$(cd "$(dirname "$0")" && pwd); items=$(dirname "$here"); root=$(cd "$items/../.." && pwd)
mkdir -p "$1"; out=$(cd "$1" && pwd); mode=$2; rm -rf "$out/src" "$out/objects"; flags=""
case $mode in
    state | exchange) cp -r "$here/harness" "$out/src"; bin=trading_state_encoders_one
        [ $mode = state ] || flags="--features trading_state_encoders/r-spot" ;;
    agents) cp -r "$items/RE-001-node115-agent-rmp-sequences/harness" "$out/src"; cp "$here"/agents/*.rs "$out/src/app/src/"; bin=app
        cp -r "$root/src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0" "$out/src/impl-serde"
        sed -i '/^\[dev-dependencies/,/^$/d; /^\[\[bench/,/^$/d' "$out/src/impl-serde/Cargo.toml" ;;
    records | counters) cp -r "$items/RE-002-node115-trading-state-encoders/harness" "$out/src"; bin="*"
        [ $mode = records ] || flags="--features trading_state_encoders/counters-module" ;;
    *) echo "unknown mode $mode" >&2; exit 2 ;;
esac
cd "$out/src"
reg=$(dirname "$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/rmp-serde-1.3.0 | head -1)")
cp -r "$reg/rmp-serde-1.3.0" rmp-serde; chmod -R u+w rmp-serde; rm -f rmp-serde/Cargo.lock rmp-serde/.cargo-ok
# the one change to the published crate: inline the constructor of the length-less buffer, on its own source line
[ -n "${PLAIN_RMP_SERDE:-}" ] || sed -i 's/^    fn from(se: &Serializer<W, C>) -> Self {$/    #[inline(always)] fn from(se: \&Serializer<W, C>) -> Self {/' rmp-serde/src/encode.rs
if [ $mode != agents ]; then
    sed -i -E "s#\"(\.\./)+(src/)#\"$root/\2#; s#\"(\.\./)+(RE-)#\"$items/\2#; s#^rmp-serde = \{ path = .*#rmp-serde = { path = \"rmp-serde\" }#" Cargo.toml */Cargo.toml
fi
# state splits only its own crate, the others split every crate
case $mode in state | exchange) units=(--config "profile.release.package.trading_state_encoders.codegen-units=$3") ;; *) units=(--config "profile.release.codegen-units=$3") ;; esac
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target" RUSTFLAGS="-C save-temps --cap-lints allow" \
    cargo +1.95.0 build --release --offline -j"${JOBS:-4}" "${units[@]}" $flags
mkdir "$out/objects"; mv "$out"/target/release/deps/$bin-*.rcgu.o "$out/objects/"
rm -rf "$out/target"
