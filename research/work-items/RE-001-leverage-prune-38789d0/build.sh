#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
root=work/${1:?fresh build name}
mkdir "$root"
cp "$p/state.rs" research/work-items/RE-001-node115-l1map-sampler/jem.rs "$root/"
# Derive structural equality for the two leverage variants used by the filter.
sed '/^pub enum Leverage/i #[derive(PartialEq)]' \
    research/work-items/RE-004-i3908-perp-and-spot-meta-wave2/assets_wave2.rs >"$root/meta.rs"
common=(-O --target x86_64-unknown-linux-gnu -Csymbol-mangling-version=v0 -Coverflow-checks=yes)
# Keep the lookup in an rlib but compile the caller in the iterator crate.
sed 's/    fn asset_info(/    pub fn asset_info(/' "$root/meta.rs" >"$root/assets.rs"
rustc +1.95.0 "${common[@]}" --edition=2021 --crate-type rlib -Ccodegen-units=1 \
    -Cembed-bitcode=yes --crate-name assets --out-dir "$root" "$root/assets.rs"
build() {
    local out="$root/$1"
    shift
    mkdir "$out" "$out/objects"
    rustc +1.95.0 "${common[@]}" --edition=2024 -Cembed-bitcode=yes -Ccodegen-units=3 \
        --out-dir "$out" --crate-name state --crate-type bin -Clto=thin -Csave-temps \
        -Clinker=true "$root/state.rs" "$@"
    cp "$out"/state.state*.rcgu.o "$out/objects/"
}
build local
{
    echo 'pub use assets::*;'
    sed -n '/^\/\/\/ .*PerpMeta::default_leverage/,/^}/p' "$root/assets.rs"
} >"$root/meta.rs"
build probe --extern assets="$root/libassets.rlib"
build tail --extern assets="$root/libassets.rlib" --cfg tail
