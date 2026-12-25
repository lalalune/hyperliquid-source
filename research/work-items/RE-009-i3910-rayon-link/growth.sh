#!/usr/bin/env bash
# Build complete object archives only, using the locked dependencies from rebuild.sh.
set -euo pipefail
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 CARGO_NET_OFFLINE=true
base=${1:?existing rebuild directory}
out=${2:?new output directory}
test ! -e "$out"
mkdir -p "$out"
t=$base/t/release/deps
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes)
for mode in internal exported realloc; do
    dir=$out/$mode
    mkdir "$dir"
    cp "$base/rayon/"{batch,record}.rs "$dir"
    cat >>"$dir/record.rs" <<'RUST'
// The three public users adapt the independent checkpoint-grow/probe.rs layouts.
#[repr(align(32))]
pub struct Wide(pub [u8; 32]);
#[cfg_attr(keep, unsafe(no_mangle))]
pub fn wide(rows: &mut Vec<Wide>, v: Wide) { rows.push(v) }
#[cfg_attr(keep, unsafe(no_mangle))]
pub fn small(rows: &mut Vec<u16>, v: u16) { rows.push(v) }
#[cfg_attr(keep, unsafe(no_mangle))]
pub fn reserve(rows: &mut Vec<Digest>, n: usize) { rows.reserve(n) }
RUST
    lanes=(slot)
    extra=()
    if [[ $mode != internal ]]; then extra=(--cfg keep); fi
    if [[ $mode = realloc ]]; then
        lanes=(slot account contract)
        cp research/work-items/RE-009-node115-abci-history-promote/growth.rs "$dir/allocator.rs"
    else
        cp "$base/rayon/allocator.rs" "$dir"
    fi
    rustc "${args[@]}" "${extra[@]}" --crate-type rlib -Ccodegen-units=1 "$dir/record.rs" -o "$dir/librecord.rlib"
    for lane in "${lanes[@]}"; do
        sub=$dir/$lane
        mkdir "$sub"
        rustc "${args[@]}" --crate-type staticlib -Clto=thin -Ccodegen-units=24 --cfg "$lane" \
            -L dependency="$t" --extern "rayon=$(echo "$t"/librayon-*.rlib)" \
            --extern "node115_abci=$(echo "$t"/libnode115_abci-*.rlib)" --extern "record=$dir/librecord.rlib" \
            "$dir/batch.rs" -o "$sub/libbatch.a"
        (cd "$sub"
         mapfile -t objects < <(ar t libbatch.a | grep -E '^libbatch\.(batch\.|librecord\.record\.).*\.rcgu\.o$')
         ar x libbatch.a "${objects[@]}")
        echo "$mode $lane 24 CGU"
    done
done
