#!/usr/bin/env bash
set -eu
out=$1
here=$(dirname "$0")
prior=research/work-items/RE-010-i3919-exchange-l1map-try-collect-outlined/probe
src=$out/candidates
mkdir -p "$src/base/src" "$src/exch/src"
cp "$prior/Cargo.lock" "$src/"
sed 's/codegen-units = 16/codegen-units = 6/' "$prior/Cargo.toml" >"$src/Cargo.toml"
cp "$prior/base/Cargo.toml" "$src/base/"
cp "$prior/exch/Cargo.toml" "$src/exch/"
cp "$here/keys.rs" "$src/exch/src/lib.rs"
cat >"$src/base/src/lib.rs" <<RS
#[path = "$PWD/$prior/base/src/lib.rs"]
pub mod shared;
pub use shared::l1x;
#[inline(never)]
pub fn sort_addresses(v: &mut [[u8;20]]) { v.sort() }
#[inline(never)]
pub fn sort_ids(v: &mut [[u8;32]]) { v.sort() }
RS
RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all" cargo +1.95.0 rustc \
    -j 1 --quiet --release --offline --locked --manifest-path "$src/Cargo.toml" \
    -p exch --lib --target-dir "$out/keys" -- -Csave-temps
