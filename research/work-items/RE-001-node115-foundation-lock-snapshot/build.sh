#!/usr/bin/env bash
set -eu
out=$1
d=$2
r=$3
mkdir -p "$out"
# Compile the same two lock-stack snapshots through the slice API.
python3 -B - "$out" <<'PY'
from pathlib import Path
import sys
out = Path(sys.argv[1])
base = Path('src/node115-base/src')
source = (base/'lock_id.rs').read_text()
for prefix in ['let stack = ', 'let stack = HELD.with(|held| ']:
    before = prefix+'held.borrow().clone()'
    assert source.count(before) == 1
    source = source.replace(before,prefix+'held.borrow().as_slice().to_vec()')
(out/'lock_id.rs').write_text(source)
worker = Path('research/work-items/RE-001-node115-foundation-lock-worker/lib.rs')
lib = worker.read_text().replace('../../../src/node115-base/src/lock_id.rs', 'lock_id.rs')
(out/'lib.rs').write_text(lib.replace('../../../src/', str(Path('src').resolve())+'/'))
driver = (worker.parent.parent/'RE-001-node115-foundation-lock-scopes/driver.rs').read_text()
needle = '    let owned ='
assert driver.count(needle) == 1
extra = '    black_box(scope(id, move || ret::<_, [u64; 4]>(prefix(block)), a));'
(out/'driver.rs').write_text(driver.replace(needle, extra+'\n'+needle))
PY
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C save-temps --out-dir "$out"
       -L "dependency=$d" -L "dependency=$r")
rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" -C codegen-units=16 \
    --remap-path-prefix "$out=lock-snapshot" -C embed-bitcode=yes -C relocation-model=pic \
    --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
    --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/lib.rs"
rustc +1.95.0 --crate-name driver --remap-path-prefix "$out=lock-snapshot" "${flags[@]}" -C codegen-units=2 -C lto=thin \
    --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" \
    --extern "rate=$out/librate.rlib" "$out/driver.rs"
