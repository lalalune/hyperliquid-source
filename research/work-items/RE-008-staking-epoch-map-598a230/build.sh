#!/bin/bash
set -eu
root=$(realpath -m "$1")
test ! -e "$root/src"
mkdir -p "$root"
cp -R research/work-items/RE-008-alt-epoch-records/harness "$root/src"
src="$root/src/l/src"
if test "${2:-}" != control; then
    cp research/work-items/RE-005-i3912-l1map-rmp-visitors/harness/l/src/prealloc.rs "$src"
    sed -i 's/Vec::with_capacity(cautious::<(K, V)>(a.size_hint()))/prealloc::rows_with_hint::<(K, V)>(a.size_hint())/g' "$src/lib.rs"
fi
sed -i '/pub fn exercise_all(b: .* {/a\    keep_epoch();\n    consume_set(std::hint::black_box(Default::default()));' "$src/lib.rs"
cat >>"$src/lib.rs" <<'RS'

#[inline(never)]
fn keep_epoch() {
    use std::{hint::black_box, ptr::drop_in_place, collections::{btree_set,btree_map,BTreeSet}};
    type Set = BTreeSet<CSigner>;
    black_box(drop_in_place::<btree_set::IntoIter<CSigner>> as *const ());
    black_box(drop_in_place::<btree_map::IntoIter<Round, Set>> as *const ());
    black_box(drop_in_place::<BTreeMap<Round, Set>> as *const ());
    black_box(drop_in_place::<Result<EpochValues<Set>, rmp_serde::decode::Error>> as *const ());
    black_box(drop_in_place::<Result<L1Map<Round, Set>, rmp_serde::decode::Error>> as *const ());
}

#[inline(never)]
fn consume_set(s: std::collections::BTreeSet<CSigner>) {
    for signer in s {std::hint::black_box(signer);}
}
RS
if test "${2:-}" != control; then echo 'pub mod prealloc;' >>"$src/lib.rs"; fi
cd "$root/src"
export CARGO_TARGET_DIR="$root"
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
rmp=$(cargo +1.95.0 metadata --offline --locked --format-version 1 | python3 -c 'import json,sys,pathlib; p,=[x for x in json.load(sys.stdin)["packages"] if x["name"]=="rmp-serde" and x["version"]=="1.3.0"];print(pathlib.Path(p["manifest_path"]).parent)')
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$rmp=$vendor/rmp-serde"
cargo +1.95.0 rustc --release --offline --locked -j2 -p alt_state_decode_bin -- -C llvm-args=-import-instr-limit=60
