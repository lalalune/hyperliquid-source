#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-small-map-json-wave4
out=$1
mode=${2:-match}
mkdir "$out"
cp -r "$p"/{Cargo.toml,Cargo.lock,src,pairs} "$out/"
cp -r research/work-items/RE-002-node115-elf-json-small-map/small_map "$out/"
sed -i -e "s|\.\./\.\./\.\./src/|$PWD/src/|g" -e '/^small_map = /c small_map = { path = "small_map" }' -e '/^\[workspace\]$/a exclude = ["small_map"]' "$out/Cargo.toml"
sed -i -e '/^small_map = /c small_map = { path = "../small_map" }' -e '/^serde = /c serde = { version = "1.0.229", features = ["derive"] }' "$out/pairs/Cargo.toml"
# Same locked versions, enable the derive already vendored for this key.
sed -i '/^name = "serde"$/,/^]/s/^ "serde_core",$/ "serde_core",\n "serde_derive",/' "$out/Cargo.lock"
echo 'models! { m_priority: Key, usize; }' >"$out/models.rs"
cat >>"$out/pairs/src/lib.rs" <<'RS'
#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Ip(std::net::Ipv4Addr),
}
RS
sed -i '/^    collections::{BTreeMap, VecDeque},/d' "$out/pairs/src/lib.rs"
if [[ $mode == test ]]; then
    cp "$(dirname "$0")/tests.rs" "$out/src/lib.rs"
    cargo +1.95.0 test --manifest-path "$out/Cargo.toml" --lib --offline --locked -j5
    exit
fi
if [[ $mode != transparent ]]; then
    # Limit optimization across the unmeasured constructor boundary.
    sed -i '/^pub fn build.*Option<SmallMap.*{$/a\    std::hint::black_box(\&pairs);' "$out/small_map/src/build.rs"
fi
args=()
if [[ $mode != default ]]; then args+=(-Cllvm-args=-force-import-all); fi
RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --manifest-path "$out/Cargo.toml" --offline --locked --release --quiet -j5 --target-dir "$out/target" --features drop_by_reference -- -Csave-temps -Clinker=true "${args[@]}"
