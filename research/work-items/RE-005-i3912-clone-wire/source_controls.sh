#!/bin/bash
# Keep accepted objects untouched. Build only the changed sources in a private copy.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=$PWD/work/$1
out=$base-negative
test ! -e "$out"
mkdir -p "$out/h"
ln -s "$base/RE-012-node115-tuple-line-writers" "$out/RE-012-node115-tuple-line-writers"
cp -R "$base/h/harness" "$out/h/"
cp -a --reflink=auto "$base/build" "$out/"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR=$out/build
export RUSTFLAGS="-Csave-temps -Cllvm-args=-threads=1"
src=$out/h/harness/action_traits_crate/src
for mutation in change_allowed remove_copy; do
    cp "$base/h/harness/action_traits_crate/src/"{deploy,vote_global}.rs "$src/"
    if [ "$mutation" = change_allowed ]; then
        sed -i 's/allowed: Option<bool>/allowed: bool/' "$src/deploy.rs"
    else
        sed -i '/^#\[derive(PartialEq, Eq, PartialOrd, Ord, Serialize, Clone, Debug, Copy)\]$/ {N; /pub struct AssetWire(/s/, Copy//;}' "$src/vote_global.rs"
    fi
    find "$out/build/release/deps" -maxdepth 1 -name "wave7*wave7_action_traits.*.rcgu.o" -delete
    cargo +1.95.0 rustc --release --offline --locked -j1 --bin wave7-action-traits \
        --manifest-path "$out/h/harness/Cargo.toml" -- \
        --remap-path-prefix="$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
    python3 -B - "$here" "$mutation" "$out/build/release/deps" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0,sys.argv[1])
import check
paths = Path(sys.argv[3]).glob("wave7*wave7_action_traits.*.rcgu.o")
objects = [check.unwind.Object(p.read_bytes()) for p in paths]
sizes = sorted(f[-1] for f in check.functions(objects) if check.MODELS[check.HIP][0] in f[0])
print(sys.argv[2], "Hip3DeployAction::clone lengths", sizes, flush=True)
check.require(bool(sizes) and 6219 not in sizes, "source mutation survived")
PY
done
