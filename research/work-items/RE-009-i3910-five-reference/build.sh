#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
out=${1:?separate scratch directory}
mkdir -p "$out"
out=$(cd "$out" && pwd)
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
rustc -vV
cargo -V
shared=$out/shared
if [[ $# == 2 ]]; then
    shared=$(cd "$2" && pwd)
else
    bash research/work-items/RE-009-i3910-visitor-reference/build.sh "$shared"
fi
python3 -B "$p/compose.py" "$shared" "$out"
rlib() {
    python3 -B - "$shared/db.json" "$1" <<'PY'
import json,sys
with open(sys.argv[1]) as f:
    name, = {s for r in map(json.loads,f) if r['reason']=='compiler-artifact'
             and r['target']['name']==sys.argv[2] for s in r['filenames'] if s.endswith('.rlib')}
print(name)
PY
}
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$shared/target/release/deps"
       -L "dependency=$shared/revm" -Clto=thin -Csave-temps
       --extern "revm_bytecode=$shared/revm/librevm_bytecode.rlib"
       --extern "tikv_jemallocator=$(rlib tikv_jemallocator)" --extern "rocksdb=$(rlib rocksdb)"
       -Clink-arg=-Wl,--unresolved-symbols=ignore-all)
sha256sum "$out/account/account.rs" "$out/batch/"*.rs
rustc "${flags[@]}" --extern "alloy_primitives=$(rlib alloy_primitives)" -Ccodegen-units=3 \
    --crate-name db_table_delete "$out/account/account.rs" -o "$out/account/linked"
rustc "${flags[@]}" -Ccodegen-units=2 --crate-name linked "$out/batch/batch.rs" -o "$out/batch/linked"
python3 -B "$p/predict.py" "$out"
python3 -B "$p/capture.py" "$out" "$shared/scanners" "$out/account" "$out/batch"
