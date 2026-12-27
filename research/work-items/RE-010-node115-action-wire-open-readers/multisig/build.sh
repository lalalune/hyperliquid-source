#!/bin/bash
# build.sh OUT [units]: OUT/objects gets the optimized objects of one offline build of the RE-010-alt-action-deserializers harness with
# main.rs of this packet (two more users of the readers), 4 codegen units and serde_json 1.0.152. Plain rustc 1.95.0 and unmodified vendored
# crates; no other LLVM tool runs. Works on Linux x86-64 and, for the same target, on macOS. The link is skipped; nothing built is run.
set -euo pipefail
out=${1:?fresh directory}; here=$(cd "$(dirname "$0")" && pwd); root=$(cd "${HL_ROOT:-$here/../../../..}" && pwd)
m=node115-alt-trading-action-deserialize; h=RE-010-alt-action-deserializers; t=x86_64-unknown-linux-gnu; I=research/work-items
mkdir "$out"; out=$(cd "$out" && pwd); mkdir -p "$out/objects" "$out/tree/src" "$out/tree/$I/$h"
for x in "$root"/src/*; do [ "${x##*/}" = $m ] || ln -s "$x" "$out/tree/src/"; done
ln -s "$root/$I/RE-012-node115-tuple-line-writers" "$out/tree/$I/"
cp -R "$root/src/$m" "$out/tree/src/$m"; cp -R "$root/$I/$h/harness" "$out/tree/$I/$h/harness"
# Optional #3912 control. Only the scratch copy gets the additional newtype.
if [ "${WRAPPED_USER:-0}" = 1 ]; then
  sed -i.bak 's/pub multi_sig_user: Address,/pub multi_sig_user: Unvalidated<Address>,/' "$out/tree/src/$m/src/types.rs"
  grep -q 'pub multi_sig_user: Unvalidated<Address>,' "$out/tree/src/$m/src/types.rs"
fi
cd "$out/tree/$I/$h/harness"; cp "$here/main.rs" src/main.rs
# Keep both the zero-size allocation path and the missing-field function address.
if [ "${MATCH_READER:-0}" = 1 ]; then
  grep -q 'pub multi_sig_user: Unvalidated<Address>,' "$out/tree/src/$m/src/types.rs"
  [ "${EXPOSE_MISSING:-0}" = 0 ]
  sed -i.bak '/^fn main() {/i\
#[inline(never)]\
fn boxed_marker<T>() { black_box(Box::new(core::marker::PhantomData::<T>)); }
  /^fn main() {/a\
    boxed_marker::<node115_alt_trading_action_deserialize::types::MultiSigPayload>();\
    black_box(serde::__private229::de::missing_field::<Action, serde_json::Error> as fn(&'\''static str) -> _);
' src/main.rs
fi
# Expose the missing Action specialization separately in the scratch harness.
if [ "${EXPOSE_MISSING:-0}" = 1 ]; then
  sed -i.bak '/^fn main() {/a\
    black_box(missing as fn(_) -> _);' src/main.rs
  cat >>src/main.rs <<'RS'
fn missing(key: &'static str) -> serde_json::Result<Action> {
    serde::__private229::de::missing_field(key)
}
RS
fi
[ -n "${JSON154:-}" ] || sed -i.bak -e 's#src/node-runtime/vendor/serde_json-1.0.154#src/global-constants/vendor/serde_json-1.0.152#' -e 's/=1\.0\.154/=1.0.152/' Cargo.toml readers/Cargo.toml
[ -n "${JSON154:-}" ] || sed -i.bak '/^name = "serde_json"$/{n;s/1\.0\.154/1.0.152/;}' Cargo.lock
rustc +1.95.0 -vV
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${2:-4} RUSTFLAGS="-Csave-temps -Awarnings"
[ -n "${SHARED:-}" ] || export CARGO_TARGET_DIR=$out/t
# jemalloc's C library is only linked, so its build script is skipped.
cargo +1.95.0 rustc --quiet --locked --offline --release --target $t --bin alt-action-harness \
 --config "target.$t.jemalloc.rustc-link-lib=[\"c\"]" --config "target.$t.jemalloc.rustc-cfg=[\"prefixed\"]" -- -Clinker=true
mv "$CARGO_TARGET_DIR/$t/release/deps"/alt_action_harness-*.rcgu.o "$out/objects/"
rm -rf "$out/t" "$out/tree"
