#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-genesis-existing-115
mkdir -p work
out=$(mktemp -d work/genesis.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys, elftools, capstone; print(sys.version.split()[0],elftools.__version__,capstone.__version__)'
cp "$p/genesis.rs" "$out/"
python3 - "$out/map.rs" <<'PY'
from pathlib import Path
import sys
s = Path("src/node115-base/src/l1_map.rs").read_text()
for method in ["insert", "into_mut"]:
    signature = f"    pub fn {method}(self"
    before = "    #[inline(always)]\n" + signature
    assert s.count(before) == 1
    s = s.replace(before, signature)
Path(sys.argv[1]).write_text(s)
PY
sha256sum src/node115-base/src/l1_map.rs
(cd "$out" && sha256sum map.rs genesis.rs)
mode=("$@")
flags=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -A dead_code --remap-path-prefix="$out"=genesis)
for b in first second; do
    mkdir "$out/$b"
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$out/$b" "$out/genesis.rs"
    python3 -B "$p/verify.py" "$out/$b" "$@"
    set --
done
rustc +1.95.0 "${flags[@]}" --test "$out/genesis.rs" -o "$out/tests"
"$out/tests" --test-threads=1

# Contrast the same source under ThinLTO with the locked allocator.
jem=research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness
target=x86_64-unknown-linux-gnu
sha256sum "$jem/Cargo.lock"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --locked --offline -j 4 --release \
    --manifest-path "$jem/Cargo.toml" --target "$target" --target-dir work/address8
j=work/address8/$target/release/deps
alloc=("$j"/libtikv_jemallocator-*.rlib)
test "${#alloc[@]}" = 1
# Keep the outer entry internal to the map module, with the two
# out-of-line calls observed at 0x3bfbf81 and 0x3bfbf89.
python3 - "$out" <<'EDIT'
from pathlib import Path
import sys
root = Path(sys.argv[1])
p = root / "map.rs"
s = p.read_text()
for name in ("entry", "or_default"):
    key = f"    pub fn {name}("
    assert s.count(key) == 1
    s = s.replace(key, "    #[inline(never)]\n" + key)
p.write_text(s + """
use crate::Genesis;
pub(crate) fn existing(g: &mut L1Map<usize, Genesis>, t: usize) -> &mut Genesis {
    g.entry(t).or_default()
}
""")
p = root / "genesis.rs"
s = p.read_text()
old = 's.genesis.entry(token).or_default()'
assert s.count(old) == 1
p.write_text(s.replace(old, 'map::existing(&mut s.genesis, token)'))
EDIT
cat >>"$out/genesis.rs" <<'RS'
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(write_existing as fn(&mut State, usize, &[(usize, u64)]));
}
RS
(cd "$out" && sha256sum map.rs genesis.rs)
for b in thin1 thin2; do
    mkdir "$out/$b"
    rustc +1.95.0 "${flags[@]}" -L "dependency=$j" --extern "tikv_jemallocator=${alloc[0]}" \
        -Clto=thin -Cllvm-args=-threads=1 -Cllvm-args=-inline-threshold=275 \
        -Csave-temps -Cembed-bitcode=yes --out-dir "$out/$b" "$out/genesis.rs"
    python3 -B "$p/thin.py" "$out/$b" "${mode[@]}"
    mode=()
done
