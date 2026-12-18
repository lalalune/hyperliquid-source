#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-004-fees-scale-search
d=work/fees-scale-search
base=src/node115-risk-deficit-collect
mkdir -p "$d"
rustc +1.95.0 -Vv
sha256sum "$p/probe.rs" "$base"/Cargo.{toml,lock}
cargo +1.95.0 build --locked --offline --release -j3 --manifest-path "$base/Cargo.toml" --target-dir "$d/deps" >"$d/cargo.log" 2>&1
libs=$d/deps/release/deps
args=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$libs"
      -Csymbol-mangling-version=v0 -Csave-temps -Clto=thin -Cllvm-args=-threads=4
      -Crelocation-model=pie -Ccodegen-units=32 --crate-type staticlib --emit=link)
for dep in rayon tikv_jemallocator; do
    files=("$libs/lib$dep-"*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    args+=(--extern "$dep=${files[0]}")
done
for run in a b direct short leaf_a leaf_b range_a range_b max_a max_b; do
    mkdir -p "$d/pie/$run"
    opt=()
    if test "$run" = direct; then opt=(--cfg direct); fi
    if test "$run" = short; then opt=(-Ccodegen-units=16); fi
    if [[ $run == leaf_* ]]; then opt=(-Cllvm-args=-import-instr-limit=40); fi
    if [[ $run == range_* ]]; then opt=(-Cllvm-args=-import-instr-limit=200); fi
    if [[ $run == max_* ]]; then opt=(-Ccodegen-units=8); fi
    rustc +1.95.0 "${args[@]}" "${opt[@]}" --out-dir "$d/pie/$run" "$p/probe.rs"
    nm -SC "$d/pie/$run"/probe.probe.*.rcgu.o | grep -E ' [tT] (<rayon::iter::chain::Chain.*drive_unindexed|<rayon::range_inclusive::Iter.*drive_unindexed|<rayon::iter::flat_map::FlatMapFolder.*>::consume_iter|rayon::iter::find_first_last::find_first::|probe::search::|<rayon::iter::plumbing::bridge::Callback<rayon::iter::flat_map|rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer)' | sort
done
