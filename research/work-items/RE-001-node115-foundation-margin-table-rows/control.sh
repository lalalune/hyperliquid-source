#!/usr/bin/env bash
# Build the same visitor with a zero-permitting ID for comparison.
set -eu
src=$(dirname "$0")
base=work/margin-u32-control
mkdir "$base"
mkdir "$base/src"
cp "$src"/{Cargo.toml,Cargo.lock,build.sh} "$base/"
sed -i 's@../../../src/@../../src/@g;s@../RE-008-alt-oracle-hip3-template/@../../research/work-items/RE-008-alt-oracle-hip3-template/@g' "$base/Cargo.toml"
sed 's/votes::MarginTableId, //' "$src/src/lib.rs" > "$base/src/lib.rs"
cat >> "$base/src/lib.rs" <<'RS'
#[derive(Debug, Deserialize, PartialOrd, Ord, PartialEq, Eq)]
pub struct MarginTableId(pub u32);
RS
sed 's/votes::MarginTableId, //;s/use row_reads::MarginTable;/use row_reads::{MarginTable, MarginTableId};/' "$src/src/main.rs" > "$base/src/main.rs"
bash "$base/build.sh" "$base/out"
