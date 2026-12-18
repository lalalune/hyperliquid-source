#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
seq=research/work-items/RE-007-risk-spot-clearinghouse-sequence
src=research/work-items/RE-001-node115-foundation-bytes-visit-seq-cgu/harness
out=$(mktemp -d work/risk-oracle-dispatch.XXXXXXXX)
echo "$out" >&2
cp -R "$src" "$out/harness"
h="$out/harness"
sed -i 's/"inline-more"/"inline-more", "allocator-api2"/' "$h/l/Cargo.toml"
echo 'allocator-api2 = { path = "../../../research/work-items/RE-008-node115-serde-json-newtype-variant/harness/vendor/allocator-api2-0.2.18" }' >>"$h/Cargo.toml"
sed -i 's|../../../../src/|../../../src/|g' "$h/Cargo.toml"
cp "$seq/Cargo.lock" "$h/"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
export RUSTFLAGS="--remap-path-prefix=$PWD=. -Csymbol-mangling-version=v0"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0
dep=work/risk-spot-seq-deps
cargo +1.95.0 build --manifest-path "$h/l/Cargo.toml" --lib --locked --offline --release -j4 --target x86_64-unknown-linux-gnu --target-dir "$dep" >"$out/cargo.log" 2>&1
d=$dep/x86_64-unknown-linux-gnu/release/deps
args=(-Ldependency="$d" -Ldependency="$dep/release/deps")
for name in alt_u256 serde rmp rmp_serde bytes hashbrown rustc_hash indexmap; do
    files=("$d"/lib"$name"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$name=${files[0]}")
done
cp -R "$h/l/src" "$out/src"
python3 - "$out/src" <<'PY'
from pathlib import Path
import sys
d=Path(sys.argv[1])
for p in d.glob('*.rs'):
 s=p.read_text().replace('pub fn run(', 'pub(crate) fn run(').replace('pub fn exercise_all(', 'fn exercise_all(')
 if p.name=='oracle_hip3.rs':
  i=s.index('    #[serde(default)]\n    pub lmpe:')
  j=s.index('    #[serde(default)]\n    pub mpcg:',i)
  g=s[i:j].splitlines(keepends=True)
  assert len(g)==10
  s=s[:i]+''.join(g[2:4]+g[:2]+g[8:]+g[4:8])+s[j:]
 if p.name=='small.rs':
  s=s.replace('#[derive(De, Default)] pub struct ErrDurGuard', '#[derive(De)] pub struct ErrDurGuard')
  s+="""
impl Default for ErrDurGuard {
    fn default() -> Self {
        Self { err_duration: Duration(60.0), first_err_time: None, last_err_time: None }
    }
}
"""
 if p.name=='lib.rs':
  s+="""
pub fn oracle(wire: &[u8]) -> Result<oracle_hip3::Oracle, rmp_serde::decode::Error> {
    rmp_serde::from_slice(wire)
}
"""
 p.write_text(s)
PY
sed '/^fn main()/,$d' "$h/b/src/main.rs" >"$out/probe.rs"
cat "$p/entry.rs" >>"$out/probe.rs"
args+=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes -A unused)
rustc +1.95.0 "${args[@]}" -Cembed-bitcode=yes --crate-type=rlib --crate-name state "$out/src/lib.rs" --out-dir "$out"
for variant in a c b d; do
    flags=()
    case "$variant" in c|d) flags=(--cfg extra) ;; esac
    mkdir "$out/$variant"
    rustc +1.95.0 "${args[@]}" --extern state="$out/libstate.rlib" -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-import-instr-limit=75 "${flags[@]}" --out-dir "$out/$variant" "$out/probe.rs"
done
python3 -B "$p/verify.py" "$out" "$@"
