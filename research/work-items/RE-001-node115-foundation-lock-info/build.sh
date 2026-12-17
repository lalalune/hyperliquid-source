#!/usr/bin/env bash
set -eu
out=$1
d=$2
r=$3
mkdir -p "$out"
python3 -B - "$out" <<'PY'
from pathlib import Path
import sys
out = Path(sys.argv[1])
source = Path('src/node115-base/src/lock_id.rs').read_text()
needle = '    fn capture(_: bool,'
assert source.count(needle) == 1
source = source.replace(needle, '    #[inline(always)]\n'+needle)
worker = Path('research/work-items/RE-001-node115-foundation-lock-worker/lib.rs')
lib = worker.read_text().replace('../../../src/node115-base/src/lock_id.rs','lock_id.rs')
(out/'lock_id.rs').write_text(source)
(out/'lib.rs').write_text(lib.replace('../../../src/',str(Path('src').resolve())+'/'))
PY
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C save-temps --out-dir "$out"
       --remap-path-prefix "$out=lock-owned" -L "dependency=$d" -L "dependency=$r")
rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" -C codegen-units=16 \
    -C embed-bitcode=yes -C relocation-model=pic \
    --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
    --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/lib.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C codegen-units=2 -C lto=thin -Cllvm-args=-inline-threshold=170 \
    --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" \
    --extern "rate=$out/librate.rlib" "$(dirname "$0")/driver.rs"
rustc +1.95.0 --test --edition=2024 -L "dependency=$d" -L "dependency=$r" \
    --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" --extern "rate=$out/librate.rlib" \
    -o "$out/check" "$(dirname "$0")/driver.rs"
"$out/check" --test-threads=1
