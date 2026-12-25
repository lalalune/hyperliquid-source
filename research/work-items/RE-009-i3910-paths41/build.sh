#!/usr/bin/env bash
# Run from a checkout of the source baseline. No network or Cargo dependency.
set -euo pipefail
p=research/work-items/RE-009-i3910-paths41
src=research/work-items
out=$(realpath -m "$1")
mkdir -p "$out"
export TMPDIR="$out" CARGO_NET_OFFLINE=true
cp "$p/collect.sh" "$out/select"
chmod +x "$out/select"
root=$PWD
rustc +1.95.0 -vV
lib=$(rustc +1.95.0 --print target-libdir)
sha256sum "$lib"/lib{std,alloc,core}-*.rlib "$p"/{build.sh,collect.sh,paths.rs} \
    "$src"/RE-009-i3910-treemap37/adapter.rs "$src"/RE-001-node115-l1map-sampler/jem.rs \
    "$src"/RE-001-family-tree-38f8cd0/state.rs "$src"/RE-001-node115-foundation-liner/{main,diagnostics}.rs \
    src/node115-base/src/{liner,limited_display}.rs
flags=(--remap-path-prefix="$root=/src" --remap-path-prefix="$out=/probe" -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Cembed-bitcode=yes)
rustc +1.95.0 --edition=2021 --crate-name jem_abi --crate-type rlib "$src"/RE-009-i3910-treemap37/adapter.rs --out-dir "$out" "${flags[@]}"
build() {
    local name=$1 units=$2 input=$3
    shift 3
    export SELECTED="$out/$name-$units"
    mkdir -p "$SELECTED"
    rustc +1.95.0 --edition=2024 --crate-name "$name" -Clto=thin -Ccodegen-units="$units" \
        -Clinker="$out/select" -Clinker-flavor=gcc --out-dir "$out" "${flags[@]}" "$input" "$@"
    (cd "$out" && sha256sum "$name-$units"/*.o)
}
for n in 1 16; do
    build paths "$n" "$p/paths.rs" --extern jem_abi="$out/libjem_abi.rlib"
    build liner "$n" "$src/RE-001-node115-foundation-liner/main.rs" --extern tikv_jemallocator="$out/libjem_abi.rlib"
done
build state 2 "$src/RE-001-family-tree-38f8cd0/state.rs" -Csymbol-mangling-version=v0
