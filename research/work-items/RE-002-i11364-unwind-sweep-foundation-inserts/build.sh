#!/usr/bin/env bash
# RE-001 #3906 and RE-002 #11364. Build the selected probes and their original controls.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items
maps=$p/RE-001-node115-l1map
packet=$p/RE-002-i11364-unwind-sweep-foundation-inserts
mkdir -p work
out=$(mktemp -d "$PWD/work/insert-frames.XXXXXXXX")
echo "$out"
export CARGO_INCREMENTAL=0
common=(+1.95.0 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes)
for src in 2dc2a60 2dc6610 2dc7250 2dc8e90; do
    bash "$p/RE-001-foundation-insert-$src/build.sh" "$out/$src"
done
bash "$p/RE-001-node115-foundation-vector-insert/build.sh" "$out/vector"

# Keep the upstream views crate and its source paths for both ordered-set cases.
probe() (
    cd "$out/$1"
    dest="$out/$2"
    mkdir "$dest"
    shift 2
    rustc "${common[@]}" --edition=2021 -Csymbol-mangling-version=v0 -Csave-temps -Clto=thin \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all --out-dir "$dest" "$@" main.rs
)
probe 2dc2a60/address address -Ccodegen-units=11 --crate-name=nested --extern views=libviews.rlib
probe 2dc8e90 set -Ccodegen-units=11 --crate-name=nested --extern views=libviews.rlib
probe 2dc2a60/record record -Ccodegen-units=10 --crate-name=probe --cfg record
probe 2dc6610 state -Ccodegen-units=9 --crate-name=probe
probe vector/first words -Ccodegen-units=11 --crate-name=probe --cfg vector
probe vector/byte1 bytes -Ccodegen-units=11 --crate-name=probe --cfg vector
mkdir "$out/pair"
cp -r "$out/2dc7250/"{base,*.rs} "$out/pair/"
sed -i '/^fn main() {/a\    std::hint::black_box(l1_map::L1Map::<u64, u64>::insert as *const ());' "$out/pair/main.rs"
probe pair tagged -Ccodegen-units=256 --crate-name=probe

# The cdylib driver retains the upstream map methods through ThinLTO.
rows() {
    local tag=$1 units=$2 src=$3 prefix=$4 driver=$5
    local dest="$out/$tag" flags=() link=()
    local cfg=${tag%-control}
    mkdir "$dest"
    if [[ $cfg != priority ]]; then flags+=(--cfg "$cfg"); fi
    case $cfg in
        priority|diagnostic|composite) link+=(-Cllvm-args=-inline-threshold=275 -Cllvm-args=-import-instr-limit=100) ;;
    esac
    flags=("${common[@]}" "${flags[@]}" --edition=2024 -Csymbol-mangling-version=v0 -Ccodegen-units="$units"
            --out-dir "$dest" --remap-path-prefix "$prefix")
    rustc "${flags[@]}" --crate-name rows --crate-type=lib -Clinker-plugin-lto "$src"
    rustc "${flags[@]}" "${link[@]}" --crate-type=cdylib -Clto=thin -Csave-temps \
        --extern rows="$dest/librows.rlib" "$driver"
}
for variant in priority:11 composite:10 diagnostic:12 payload:10 beat:11 pow:10 w9:10 onz:10; do
    key=${variant%:*}
    driver=$maps-payload-inserts/driver.rs
    case $key in
        priority) dir=$maps-priority-insert ;;
        composite|diagnostic) dir=$maps-handoff-inserts ;;
        payload|beat) dir=$maps-payload-inserts ;;
        *) dir=$p/RE-001-node115-foundation-l1map-address-inserts
           driver=$maps-composite-rows/driver.rs ;;
    esac
    src=$dir/rows.rs
    prefix=$dir=base/src/l1_map
    if [[ $key == diagnostic ]]; then src=$dir/diagnostic.rs; fi
    if [[ $key == pow || $key == w9 || $key == onz ]]; then
        prefix=$dir/../RE-001-node115-foundation-l1map-insert-inlined=base
    fi
    rows "$key" "${variant#*:}" "$src" "$prefix" "$driver"
    rows "$key-control" 16 "$src" "$prefix" "$driver"
done
python3 -B - "$maps-insert-cleanup/census.py" "$out/cleanup" <<'PY'
from pathlib import Path
import runpy
import sys
runpy.run_path(sys.argv[1])["build"](Path(sys.argv[2]))
PY
python3 -B "$packet/replay.py" --objects "$out"
