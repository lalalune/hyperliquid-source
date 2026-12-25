#!/usr/bin/env bash
# Run in a fresh private scratch directory. The probes are compiled only.
set -eu
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
d=$(cd "$1" && pwd)
src=research/work-items/RE-002-node115-elf-root-constructors/nodes.rs
python3 -B - "$src" "$d" <<'PY'
from pathlib import Path
import sys
s, dest = Path(sys.argv[1]).read_text(), Path(sys.argv[2])
node, rest = s.split('#[inline(never)]\nfn children<const N: usize>() -> Node ')
body = rest.split('\nfn main()')[0]
(dest/'node.inc').write_text(node)
(dest/'body.inc').write_text(body.replace('{\n', '{\n    const N: usize = 3;\n', 1))
PY
cp "$p/probe.rs" "$d/probe.rs"
cd "$d"
export RAYON_NUM_THREADS=1 CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true
rustc +1.95.0 -vV
flags=(+1.95.0 --edition 2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 -Cembed-bitcode=yes -Csymbol-mangling-version=v0)
for model in private split mixed nonpic; do
    mkdir "$model"
    if [[ $model == nonpic ]]; then flags+=(-Crelocation-model=static); fi
    rustc "${flags[@]}" --cfg hub --cfg "$model" --crate-type rlib --crate-name hub --out-dir "$model" probe.rs
    rustc "${flags[@]}" --cfg "$model" -Csave-temps -Clto=thin --crate-name localprobe \
        --extern "hub=$model/libhub.rlib" -o "$model/test" probe.rs
    python3 -B "$p/probe.py" "$model"
done
