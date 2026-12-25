#!/usr/bin/env bash
# MIT. Independently remove the second serde error format while retaining the EvmDb model.
set -eu
src=research/work-items
scratch=${1:?supply the scratch directory used by build.sh}
scratch=$(cd "$scratch" && pwd)
d="$scratch/control"
mkdir -p "$d"
for item in RE-011-evm-state-rmp-3197450/db.rs RE-002-node115-deps-wave-join/jem/Cargo.toml \
            RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs; do
    mkdir -p "$d/$(dirname "$item")"
    cp "$src/$item" "$d/$item"
done
h="$d/RE-009-i3910-libs34/harness"
mkdir -p "$h/src"
for f in Cargo.toml Cargo.lock src/main.rs; do
    sed -e 's/^name = "libs34"$/name = "reduced"/' -e '/duplicate_field as/d' \
        "$src/RE-009-i3910-libs34/harness/$f" > "$h/$f"
done
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
RUSTFLAGS="-Csave-temps" cargo +1.95.0 build --offline -j1 --release --locked \
    --manifest-path "$h/Cargo.toml" --target-dir "$scratch/lib"
PYTHONPATH="$src/RE-009-i3910-libs34" python3 -B - "$scratch/lib" <<'PY'
from pathlib import Path
import sys
from capture import check, probe

for name, expected in [("libs34", 104), ("reduced", 97)]:
    image, _, units = probe(Path(sys.argv[1]), name)
    key, = [n for n in units if "7missing17h" in n]
    obj, sec = units[key]
    n = len(obj.section(sec))
    offsets = sorted(obj.relocations(sec))
    print(name, key, "size", n, "fields", offsets)
    check(n == expected and offsets == ([28, 40, 55] if n == 104 else [28, 48]), "serde control")
    check(image.frame(image.symbols[key])["range"] == n, "linked control")
PY
