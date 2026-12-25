#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(cd "${1:?dependency build directory}" && pwd)
deps="$work/deps/release/deps"
evm="$work/evm/release/deps"
out=${2:?output}
shift 2
mkdir "$out"
out=$(cd "$out" && pwd)
cd "$out"
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0
       -Cllvm-args=-threads=1 -L "dependency=$deps" -L "dependency=$out" -Awarnings)
test -d "$evm"
test -d "$deps"
flags+=(-L "dependency=$evm")
for pkg in rocksdb tikv_jemallocator chrono rmp_serde rmp serde serde_json alloy_primitives evm_ser_wire const_hex itoa; do
    case "$pkg" in rocksdb|tikv_jemallocator|chrono) dir=$deps;; *) dir=$evm;; esac
    choices=("$dir"/lib$pkg-*.rlib)
    test "${#choices[@]}" = 1
    test -f "${choices[0]}"
    flags+=(--extern "$pkg=${choices[0]}")
done
units=24
rename=false
for choice in "$@"; do
    case "$choice" in
        cgu*) units=${choice#cgu};;
        neg_result|neg_vec|neg_saturating|neg_key|ctl_endian|ctl_wrap|ctl_threshold) flags+=(--cfg "$choice");;
        neg_label) rename=true;;
        *) echo "Unknown variant $choice" >&2; exit 2;;
    esac
done
rustc "${flags[@]}" --crate-type=rlib --crate-name=base -Ccodegen-units=16 -Clinker-plugin-lto \
    "$here/../RE-012-node115-tuple-line-writers/probe/base/src/lib.rs"
flags+=(--extern "base=$out/libbase.rlib")
cp "$here/../../../src/node115-base/src/build_mode.rs" .
cp "$here"/{table,codec,tracker}.rs .
for pkg in table codec tracker; do
    rustc "${flags[@]}" --crate-type=rlib --crate-name="$pkg" -Ccodegen-units=16 -Clinker-plugin-lto "$pkg.rs"
    flags+=(--extern "$pkg=$out/lib$pkg.rlib")
done
cp -R "$here/../RE-011-node115-evm-block-writers/harness/l/src" src
patch -d src -p1 < "$here/../RE-011-evm-archive-rmp-5af60d0/evm.patch"
cat >src/probe.rs <<'RS'
#[forbid(unsafe_code)]
pub mod evm;
#[forbid(unsafe_code)]
pub mod fill0;
#[forbid(unsafe_code)]
pub mod fill1;
#[forbid(unsafe_code)]
pub mod fill2;
#[forbid(unsafe_code)]
pub mod fill3;
#[forbid(unsafe_code)]
mod fixture {
    use super::{evm,fill0,fill1,fill2,fill3};
    use serde::Serialize;
    use std::hint::black_box;
RS
sed -n '/^use evm::\*/,$p' src/lib.rs >>src/probe.rs
cat >>src/probe.rs <<'RS'
}
#[no_mangle]
pub fn retain_exercise() -> fn() {fixture::exercise}
RS
cat "$here/app.rs" >>src/probe.rs
sed -i '/^pub struct BlockAndReceipts {/i #[repr(C)]' src/evm.rs
# The journal borrows the block. Replace just the generic bounds so that
# the same row loop handles the three specializations.
put="$here/../RE-009-i3910-storage-dec24-block-write/harness/row/src/put.rs"
sed 's/K: Part + Ord, L: Part + Ord, V: serde::Serialize + Clone/K: JournalKey + Ord, L: Part + Ord + Serialize, V: serde::Serialize/' "$put" >src/put.rs
grep -q 'impl<K: JournalKey' src/put.rs
cp "$here"/{row,projection}.rs src/
if "$rename"; then
    sed -i '/^    pub receipts: Vec<Receipt>,/i \    #[serde(rename = "receiptz")]' src/evm.rs
fi
printf '%s\n' 'pub use crate::projection::NodeBlock;' >>src/evm.rs
rustc "${flags[@]}" --crate-type=staticlib --crate-name=evm_ser -Ccodegen-units="$units" -Clto=thin src/probe.rs -o app.a
mapfile -t members < <(ar t app.a |grep -E '^app\.evm_ser\..*rcgu.o$')
test "${#members[@]}" -gt 0
ar x app.a "${members[@]}"
nm -S *.o | grep -E ' [Tt] (route|.*put_(block|height|place))'
mkdir data
mapfile -t rocks < <(ar t app.a |grep -E '^app\.rocksdb-.*rcgu.o$')
test "${#rocks[@]}" -gt 0
(cd data && ar x ../app.a "${rocks[@]}")
rm app.a
