#!/usr/bin/env bash
# Run from the repository root. This builds only independently authored code.
set -euo pipefail
p=$(dirname "$0")
d=${1:?expected scratch directory}
mkdir -p "$d"
d=$(cd "$d" && pwd)
deps=$d/native/release/deps
events=$d/event/release/deps
cargo +1.95.0 build --release --locked --offline -j1 \
    --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml \
    --target-dir "$d/native" --config 'profile.release.lto=false' \
    -p tikv-jemallocator -p hashbrown -p equivalent >"$d/native.log" 2>&1
cargo +1.95.0 build --release --locked --offline -j1 \
    --manifest-path src/node115-overflow-event/Cargo.toml \
    -p parking_lot --target-dir "$d/event" >"$d/event.log" 2>&1
jem=("$deps"/libtikv_jemallocator-*.rlib)
brown=("$deps"/libhashbrown-*.rlib)
eq=("$deps"/libequivalent-*.rlib)
pl=("$events"/libparking_lot-*.rlib)
test "${#jem[@]}:${#brown[@]}:${#eq[@]}:${#pl[@]}" = 1:1:1:1
base=research/work-items/RE-004-node115-spot-balance-apply-delta/harness/l1/src
map=src/node115-base/src/l1_map.rs
rust=(rustc +1.95.0 -O -Coverflow-checks=yes)
# Keep the evidence's full event symbol stable across Cargo workspace roots.
# Cargo supplies the locked dependencies. Compile the unchanged event crate
# with its release profile, using a repository-relative source path.
"${rust[@]}" --edition=2024 --crate-type=rlib --crate-name=node115_overflow_event \
    -Ccodegen-units=16 -Ldependency="$events" --extern parking_lot="${pl[0]}" \
    --out-dir "$d" src/node115-overflow-event/src/lib.rs
compile_metadata() {
    local source=$1 directory=$2
    "${rust[@]}" --edition=2024 --crate-type=rlib --crate-name=metadata -Ccodegen-units=16 \
        -Ldependency="$deps" --extern tikv_jemallocator="${jem[0]}" --out-dir "$directory" \
        --remap-path-prefix="$out=spotdebit" --remap-path-prefix="$source=l1/src/spot_meta.rs" "$source"
}
compile_split() {
    local library=$1 directory=$2 outputs=$3
    "${rust[@]}" --edition=2024 --crate-type=bin --crate-name=debit --emit="$outputs" \
        -Ccodegen-units=1 -Ldependency="$deps" -Ldependency="$events" \
        --extern node115_overflow_event="$d/libnode115_overflow_event.rlib" --extern metadata="$library/libmetadata.rlib" \
        --extern indexmap="$dest/libindexmap.rlib" --out-dir "$directory" \
        --remap-path-prefix="$out=spotdebit" --remap-path-prefix="$out/l1=l1" "$out/debit.rs"
}
for pass in a b; do
    out=$d/$pass
    mkdir -p "$out/l1/src"
    cp -R "$base"/{qtys,spot_clearinghouse} "$out/l1/src/"
    cp "$p"/{metadata,debit,cases}.rs "$out/"
    sed -e 's/    pub fn entry(/    #[inline(never)] pub fn entry(/' \
        -e 's/    pub fn or_default(/    #[inline(never)] pub fn or_default(/' "$map" >"$out/map.rs"
    sed 's/    pub fn entry(/    #[inline(always)] pub fn entry(/' "$map" >"$out/tm.rs"
    compile_metadata "$out/metadata.rs" "$out"
    if [ "$pass" = a ]; then
        # Compile a distinct byte-wide read as an ABI negative control.
        mkdir -p "$d/narrow"
        sed 's/self.tag as u32/self.tag as u8/' "$out/metadata.rs" >"$out/narrow.rs"
        compile_metadata "$out/narrow.rs" "$d/narrow"
    fi
    for mode in plain keyed; do
        dest=$out/$mode
        mkdir -p "$dest"
        cp -R src/node115-risk-spot-hold-reserve/vendor/indexmap-2.7.1/src/. "$dest/"
        outer=never
        inner=always
        if [ "$mode" = keyed ]; then
            outer=always
            inner=never
        else
            sed -i 's/    fn insert_unique(self,/    #[inline(never)] fn insert_unique(self,/' "$dest/map/core.rs"
        fi
        sed -i -e "s/    pub fn entry(\&mut self, key: K)/    #[inline($outer)] pub fn entry(\&mut self, key: K)/" \
            -e 's/    pub(crate) fn hash</    #[inline(never)] pub(crate) fn hash</' "$dest/map.rs"
        sed -i -e "s/    pub(crate) fn entry(\&mut self, hash: HashValue/    #[inline($inner)] pub(crate) fn entry(\&mut self, hash: HashValue/" \
            -e 's/    pub fn or_default(self)/    #[inline(never)] pub fn or_default(self)/' "$dest/map/core/entry.rs"
        "${rust[@]}" --edition=2021 --crate-type=rlib --crate-name=indexmap --cfg 'feature="std"' \
            -Ccodegen-units=1 -Ldependency="$deps" --extern hashbrown="${brown[0]}" \
            --extern equivalent="${eq[0]}" --out-dir "$dest" --remap-path-prefix="$dest=z_vendor/indexmap/src" "$dest/lib.rs"
        compile_split "$out" "$dest" link,obj
        if [ "$pass" = a ]; then
            mkdir -p "$d/narrow/$mode"
            compile_split "$d/narrow" "$d/narrow/$mode" obj
        fi
        echo "$pass/$mode"
        "$dest/debit"
    done
done
