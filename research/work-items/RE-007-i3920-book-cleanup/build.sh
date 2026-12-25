#!/usr/bin/env bash
# Run from the repository root. One compiler invocation at a time, no link.
set -euo pipefail
p=research/work-items/RE-007-i3920-book-cleanup
d=${1:?fresh scratch directory under work/}
[[ $d == work/* && $d != *..* && ! -e $d ]]
mkdir -p "$d"/{deps,perp,spot,trees}
export TMPDIR="$PWD/$d"
v="$PWD/src/node115-risk-spot-hold-reserve/vendor"
rust=(rustc +1.95.0 --target x86_64-unknown-linux-gnu -O -Coverflow-checks=yes --remap-path-prefix="$PWD"=.)
lib=("${rust[@]}" --crate-type=rlib --cap-lints=allow --out-dir "$d/deps" -Ldependency="$d/deps")
"${lib[@]}" --crate-name equivalent "$v/equivalent-1.0.3/src/lib.rs"
"${lib[@]}" --crate-name allocator_api2 --edition=2021 \
  research/work-items/RE-001-node115-fam-a-type-drop-glue/harness/a/src/lib.rs
"${lib[@]}" --crate-name hashbrown --edition=2021 --cfg 'feature="allocator-api2"' \
  --cfg 'feature="inline-more"' --cfg 'feature="equivalent"' --cfg 'feature="raw-entry"' \
  --extern equivalent="$d/deps/libequivalent.rlib" --extern allocator_api2="$d/deps/liballocator_api2.rlib" \
  "$v/hashbrown-0.15.2/src/lib.rs"
"${lib[@]}" --crate-name indexmap --edition=2021 --cfg 'feature="std"' \
  --extern equivalent="$d/deps/libequivalent.rlib" --extern hashbrown="$d/deps/libhashbrown.rlib" \
  "$v/indexmap-2.7.1/src/lib.rs"

build() {
  local out="$d/$1" units=4
  if [[ $1 == trees ]]; then units=2; fi
  shift
  "${rust[@]}" --edition=2024 --crate-name probe --crate-type=bin -Csave-temps -Clinker=true \
    -Clto=thin -Ccodegen-units="$units" --out-dir "$out" -Ldependency="$d/deps" \
    --extern indexmap="$d/deps/libindexmap.rlib" "$@" "$p/model.rs"
}
append() {
  local out="$d/append"
  mkdir -p "$out"
  "${rust[@]}" --edition=2024 --crate-type=rlib --crate-name book_support --cfg append \
    -Ldependency="$d/deps" --extern indexmap="$d/deps/libindexmap.rlib" --out-dir "$out" "$p/model.rs"
  "${rust[@]}" --edition=2024 --crate-name probe --crate-type=bin -Csave-temps -Clinker=true \
    -Clto=thin -Ccodegen-units=16 --out-dir "$out" -Ldependency="$d/deps" \
    --extern indexmap="$d/deps/libindexmap.rlib" --extern book_support="$out/libbook_support.rlib" "$p/caller.rs"
}

append
build perp
build spot --cfg spot -Cllvm-args=-inline-threshold=300
build trees --cfg trees -Cllvm-args=-inline-threshold=350
if [[ ${2-} == controls ]]; then
  mkdir "$d"/{short,lower}
  build short --cfg short_queue
  build lower --cfg spot
fi
