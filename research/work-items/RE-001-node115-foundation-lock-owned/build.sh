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
driver = (worker.parent.parent/'RE-001-node115-foundation-lock-scopes/driver.rs').read_text()
needle = '    let owned ='
assert driver.count(needle) == 1
driver = driver.replace(needle, '''    let other = black_box((Cleanup([0; 64]), x));
    scope(id, #[inline(never)] move || work(other), a);
    let other = black_box((Cleanup([0; 64]), x));
    black_box(scope(id, #[inline(never)] move || ret::<_, [u64; 4]>(other), a));
'''+needle)
driver += '''
// ABI probe for a separately called, potentially unwinding destructor.
struct Cleanup([u64; 64]);
impl Drop for Cleanup {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(&self.0);
        if self.0[0] != 0 {
            panic!()
        }
    }
}
'''
for style in ('vector', 'slice'):
    root = out/style
    root.mkdir(exist_ok=True)
    if style == 'slice':
        for prefix in ['let stack = ', 'let stack = HELD.with(|held| ']:
            old = prefix+'held.borrow().clone()'
            assert source.count(old) == 1
            source = source.replace(old,prefix+'held.borrow().as_slice().to_vec()')
    (root/'lock_id.rs').write_text(source)
    (root/'lib.rs').write_text(lib.replace('../../../src/',str(Path('src').resolve())+'/'))
    (root/'driver.rs').write_text(driver)
PY
for style in vector slice; do
    root="$out/$style"
    flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C save-temps --out-dir "$root"
           --remap-path-prefix "$root=lock-owned" -L "dependency=$d" -L "dependency=$r")
    rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" -C codegen-units=16 \
        -C embed-bitcode=yes -C relocation-model=pic \
        --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
        --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$root/lib.rs"
    rustc +1.95.0 --crate-name driver "${flags[@]}" -C codegen-units=2 -C lto=thin \
        --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" \
        --extern "rate=$root/librate.rlib" "$root/driver.rs"
done
