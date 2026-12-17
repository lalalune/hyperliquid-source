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
base = Path('research/work-items')
source = Path('src/node115-base/src/lock_id.rs').read_text()
start = source.index('    #[track_caller]\n    fn track<')
end = source.index('\n}',start)

# Specialize tracking to the two normal exits at 0x154c467 and 0x154c687.
# The guard, order checks, stack, worker diagnostics and release stay intact.
def replace(s, old, new):
    assert s.count(old) == 1, old
    return s.replace(old,new)

scope = source[start:end]
for before,after in [
    ('#[track_caller]', '#[track_caller]\n    #[inline(never)]'),
    ('fn track<T: TrackingDetails, R>', 'pub fn track_admitted'),
    ('impl FnOnce(T) -> R', 'impl FnOnce()'),
    (') -> R {', ') -> bool {'),
    ('return run(T::capture(false, Vec::new()));', 'run();\n            return false;'),
    ('T::capture(recursive, violations)', 'drop(violations)'),
    ('(_guard, detail)', '(_guard, ())'),
    ('run(detail)', 'run();\n        false'),
]:
    scope = replace(scope,before,after)
(out/'lock_id.rs').write_text(source[:end]+'\n'+scope+source[end:])
lib = (base/'RE-001-node115-foundation-lock-worker/lib.rs').read_text()
lib = replace(lib,'../../../src/node115-base/src/lock_id.rs','lock_id.rs')
(out/'lib.rs').write_text(lib.replace('../../../src/',str(Path('src').resolve())+'/'))
driver = (base/'RE-001-node115-foundation-lazy-admission/driver.rs').read_text()
driver = replace(driver,'id.worker_scope(', 'id.track_admitted(')
p = driver.index('    );\n    // Both normal')
q = driver.index('}\n\n#[inline(never)]\nfn run',p)
(out/'driver.rs').write_text(driver[:p]+'    )\n'+driver[q:])
PY
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes --out-dir "$out"
       --remap-path-prefix "$out=lazy-scope" -L "dependency=$d" -L "dependency=$r")
rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" -C codegen-units=16 \
    -C embed-bitcode=yes -C relocation-model=pic \
    --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
    --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/lib.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C codegen-units=16 -C lto=thin -C save-temps \
    --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" \
    --extern "rate=$out/librate.rlib" "$out/driver.rs"
rustc +1.95.0 --edition=2024 --test -L "dependency=$d" -L "dependency=$r" \
    --extern "rate=$out/librate.rlib" -o "$out/checks" "$(dirname "$0")/checks.rs"
"$out/checks" --test-threads=1
