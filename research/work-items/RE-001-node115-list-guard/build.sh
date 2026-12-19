set -euo pipefail
dir=$1
mkdir "$dir"
(
sed -n '/^use std::{alloc/,/^static ALLOCATOR/p' research/work-items/RE-001-node115-foundation-smallmap-result-drops/harness/src/main.rs | sed "s/collections::BTreeMap, //;s/, io,/,/"
sed -n '/^#\[repr(C)\]/,$p' research/work-items/RE-002-rayon-list-complete/probe/lib_tr2/src/lib.rs
cat <<'RS'
use std::collections::LinkedList;
fn retain<T>() {
    black_box(drop_in_place::<LinkedList<Vec<T>>> as unsafe fn(_));
    black_box(drop_in_place::<[T]> as unsafe fn(_));
}
fn main() {
    retain::<Entry>();
    retain::<(Entry,u64)>();
    retain::<(String,[u64;7])>();
    retain::<[u64;10]>();
}
RS
) > "$dir/main.rs"
rustc +1.95.0 -O -Coverflow-checks=yes --edition 2021 --crate-name batch -Csymbol-mangling-version=v0 --out-dir "$dir" "$dir/main.rs" -Csave-temps -Clinker=true -Clto=fat -Ccodegen-units=16
