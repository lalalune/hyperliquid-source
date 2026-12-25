#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-paths41
out=$(realpath -m "$1")
export TMPDIR="$out" CARGO_NET_OFFLINE=true
sha256sum "$p"/{sorted.rs,more.sh}
for n in 2 4 6 8 12 16;do
    export SELECTED="$out/sorted-$n"
    mkdir -p "$SELECTED"
    rustc +1.95.0 --edition=2024 --crate-name paths --extern jem_abi="$out/libjem_abi.rlib" \
        --remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/probe" -Copt-level=3 \
        -Coverflow-checks=yes -Crelocation-model=pie -Cembed-bitcode=yes -Clto=thin \
        -Ccodegen-units="$n" -Clinker="$out/select" -Clinker-flavor=gcc --out-dir "$out" "$p/sorted.rs"
    (cd "$out" && sha256sum "sorted-$n"/*.o)
done
