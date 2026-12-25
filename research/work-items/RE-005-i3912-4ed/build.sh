#!/usr/bin/env bash
# RE-005 #3912. Produce independent x86-64 compiler objects. No executable is linked or run.
set -euo pipefail
p=$PWD/research/work-items/RE-005-i3912-4ed
[[ $# == 1 && $1 =~ ^work/[A-Za-z0-9_-]+$ ]] || { echo 'expected work/NEW_DIRECTORY'; exit 2; }
out=$PWD/$1
mkdir "$out"
export CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0'
rustc +1.95.0 -vV
cargo +1.95.0 -V
t="$out/target"
target=x86_64-unknown-linux-gnu
deps=$t/$target/release/deps
# Reuse the audited state model, its real dependencies, allocator entry points and the fee types.
mkdir "$out/src"
h=$out/src/h
cp -r research/work-items/RE-008-fam-a-order-decoders/state "$h"
(cd "$h" && patch -s -p1 <"$p/../RE-005-i3912-seqmap-fee-readers/fee.patch")
python3 "$p/prepare.py" "$h"
cargo +1.95.0 build --locked --offline --release --target "$target" --manifest-path "$h/Cargo.toml" \
    --target-dir "$t" -p fam_a_decode --features 'exchange second' --lib \
    --config profile.release.package.fam_a_decode.codegen-units=7 >"$out/cargo.log" 2>&1 || {
        tail -30 "$out/cargo.log"
        exit 1
    }

rust=(rustc +1.95.0 --edition 2021 --target "$target" -Copt-level=3 -Coverflow-checks=yes
      -Csymbol-mangling-version=v0 -L "dependency=$deps" -L "dependency=$t/release/deps" -Awarnings)
externs() {
    args=()
    local lib
    for lib in "$@"; do
        local files=("$deps"/lib"$lib"-*.rlib)
        [[ ${#files[@]} == 1 && -s ${files[0]} ]]
        args+=(--extern "$lib=${files[0]}")
    done
}
for mode in simple explicit; do
    dir="$out/$mode"
    mkdir "$dir"
    cp -r src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0 "$dir/indexmap"
    (
        cd "$dir"
        # Scratch copies only. The only changes to indexmap are inlining hints.
        sed -i '/^    pub fn insert_full(/i\    #[inline]' indexmap/src/map.rs
        sed -i '/^    pub(crate) fn insert_full(/i\    #[inline(always)]' indexmap/src/map/core.rs
        externs serde equivalent hashbrown
        "${rust[@]}" --cfg 'feature="std"' --cfg 'feature="serde"' --cfg 'feature="default"' \
            --crate-type=rlib --crate-name=indexmap -Clinker-plugin-lto -Cembed-bitcode=no \
            "${args[@]}" indexmap/src/lib.rs
        cp "$h"/l/src/*.rs .
        if [[ "$mode" == explicit ]]; then
            python3 "$p/prepare.py" --explicit lib.rs
        fi
        sed 's/fam_a_decode::exercise_all/pairs::exercise_all/' "$h/b/src/main.rs" > main.rs
        externs serde rmp_serde serde_json hashbrown rmp bytes rustc_hash alt_u256
        rust+=(--cfg 'feature="rmp"' --cfg 'feature="json"' --cfg 'feature="book"'
               --cfg 'feature="exchange"' --cfg 'feature="second"')
        "${rust[@]}" --crate-type=rlib --crate-name=pairs -Clinker-plugin-lto -Cembed-bitcode=no \
            -Ccodegen-units=5 --extern "indexmap=$dir/libindexmap.rlib" "${args[@]}" lib.rs
        # true is a no-op linker. Only the post-ThinLTO ELF ET_REL inputs are used.
        "${rust[@]}" -Csave-temps -Ccodegen-units=16 -Clto=thin -L "dependency=$dir" \
            --extern pairs=libpairs.rlib -Clinker=true main.rs
        sha256sum main.pairs.*.rcgu.o.rcgu.o
    )
done
