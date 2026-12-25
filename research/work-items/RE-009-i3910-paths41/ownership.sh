#!/usr/bin/env bash
# No final executable or Cargo downloads.
set -euo pipefail
p=research/work-items/RE-009-i3910-paths41
src=research/work-items/RE-009-i3910-treemap37/adapter.rs
out=$(realpath -m "$1")
mkdir -p "$out"
export TMPDIR="$out" CARGO_NET_OFFLINE=true
cp "$p/collect.sh" "$out/select"
chmod +x "$out/select"
rustc +1.95.0 -vV
sha256sum "$p"/{ownership.rs,ownership.sh,collect.sh} "$src"
flags=(--remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/probe" -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Cembed-bitcode=yes)
rustc +1.95.0 --edition=2021 --crate-name jem_abi --crate-type rlib "$src" --out-dir "$out" "${flags[@]}"
for n in 1 3 8; do
    export SELECTED="$out/ownership-$n"
    mkdir -p "$SELECTED"
    rustc +1.95.0 --edition=2024 --crate-name paths --extern jem_abi="$out/libjem_abi.rlib" \
        "${flags[@]}" -Clto=thin -Ccodegen-units="$n" -Clinker="$out/select" -Clinker-flavor=gcc \
        --out-dir "$out" "$p/ownership.rs"
    (cd "$out" && sha256sum "ownership-$n"/*.o)
done
