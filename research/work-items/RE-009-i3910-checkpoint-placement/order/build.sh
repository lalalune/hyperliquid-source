#!/usr/bin/env bash
# Additional orders from the same rows.rlib and Rust inputs as ../rebuild.sh.
set -euo pipefail
p=$(cd "$(dirname "$0")/.." && pwd)
input=$(cd "${1:?joined build directory}" && pwd)
out=${2:?new scratch directory}
mkdir -p "$out"
out=$(cd "$out" && pwd)
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
rustc -vV
d="$input/target/release/deps"
libs="$input/support/release/deps"
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$d")
for crate in revm_bytecode alloy_primitives serde rmp_serde tikv_jemallocator base64 rocksdb; do
    args+=(--extern "$crate=$(echo "$d"/lib"$crate"-*.rlib)")
done
args+=(-L "dependency=$libs" --extern "rayon=$(echo "$libs"/librayon-*.rlib)"
       --extern "node115_abci=$(echo "$libs"/libnode115_abci-*.rlib)" --extern "rows=$input/librows.rlib")
case_dir=$(mktemp -d "$out/tmp.XXXXXX")
trap 'rm -rf "$case_dir"' EXIT
# Fixed matrix. Keep every result including changed codegen or failed builds.
for variant in default-14 cgu-8 cgu-12 cgu-16 cgu-20 cgu-24 order-{0..11}; do
    units=14
    extra=()
    case $variant in
        cgu-*) units=${variant#cgu-} ;;
        order-*) extra=(-Cmetadata="$variant") ;;
    esac
    echo "start $variant"
    mkdir -p "$out/$variant"
    if rustc "${args[@]}" "${extra[@]}" -Ccodegen-units="$units" -Clto=thin -Csave-temps \
       -Clink-arg=-Wl,--unresolved-symbols=ignore-all --crate-name probe "$p/probe.rs" -o "$case_dir/probe"; then
        cp "$case_dir"/probe.probe.*.rcgu.o "$out/$variant/"
        nm -n -S --defined-only "$case_dir/probe" | grep -E ' [tT] .*(10checkpoint|5apply|6decode|4scan|10par_extend)17h' >"$out/$variant/nm.txt"
        echo "complete $variant"
    else
        echo "compile error $variant"
    fi
    rm -rf "$case_dir"/*
done
