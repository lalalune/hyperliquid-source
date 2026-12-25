#!/usr/bin/env bash
# Run from the repository root. One rustc invocation at a time, no executable.
set -euo pipefail
p=research/work-items/RE-007-node115-i3920-pair-a
case ${1-} in ""|.*|*[!a-zA-Z0-9_-]*) exit 2;; esac
out=work/i3920-pair-a/${1:?build name}
extra=()
if [[ ${2-} == control ]]; then extra=(--cfg aggregate_default); fi
mkdir -p work/i3920-pair-a
mkdir "$out"
export TMPDIR=$PWD/$out
v=src/node115-risk-spot-hold-reserve/vendor
c=(rustc +1.95.0 -O -Coverflow-checks=yes --out-dir "$out")
lib=("${c[@]}" --crate-type=rlib --cap-lints=allow)
"${lib[@]}" --crate-name equivalent "$v/equivalent-1.0.3/src/lib.rs"
"${lib[@]}" --edition=2021 --crate-name hashbrown "$v/hashbrown-0.15.2/src/lib.rs"
"${lib[@]}" --edition=2021 --crate-name indexmap --cfg 'feature="std"' \
    --extern hashbrown="$out/libhashbrown.rlib" --extern equivalent="$out/libequivalent.rlib" \
    "$v/indexmap-2.7.1/src/lib.rs"
"${c[@]}" --edition=2024 --crate-name probe --crate-type=bin -Csave-temps -Clinker=true \
    -Clto=thin -Ccodegen-units=8 "${extra[@]}" -Ldependency="$out" --extern indexmap="$out/libindexmap.rlib" "$p/book.rs"
