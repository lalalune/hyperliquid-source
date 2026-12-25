#!/bin/bash
# Omit only the extra BTreeMap<u64, Action> clone reference in a scratch copy.
set -euo pipefail
base=$PWD/work/${1:?completed build name}
[[ "$1" =~ ^[a-z0-9_-]+$ && ! -e "$base/control" ]] || exit 2
d=$base/build/release/deps
probe=$base/h/harness
libs=()
for lib in node115_action_traits tikv_jemallocator serde serde_json rmp_serde; do
    files=("$d"/lib"$lib"-*.rlib)
    [[ ${#files[@]} == 1 && -f "${files[0]}" ]] || exit 3
    libs+=(--extern "$lib=${files[0]}")
done
mkdir "$base/control"
sed '/BTreeMap<u64, A::Action>/d' "$probe/src/main.rs" > "$base/control/main.rs"
for u in 2 4; do
    out=$base/control/$u
    mkdir "$out"
    rustc +1.95.0 --edition=2021 --crate-name wave7_action_traits -Copt-level=3 \
        -Coverflow-checks=yes -Ccodegen-units="$u" -Clto=thin -Csave-temps -Cllvm-args=-threads=1 \
        -L dependency="$d" "${libs[@]}" --out-dir "$out" "$base/control/main.rs" \
        --remap-path-prefix="$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
done
python3 -B - "$base/control" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, "tools")
from unwind_compare_115 import Object, require

for units, other in [(2, 6296), (4, 6212)]:
    results = {}
    for path in (Path(sys.argv[1]) / str(units)).glob("wave7_action_traits.wave7_action_traits.*rcgu.o"):
        obj = Object(path.read_bytes())
        for names, sec, off, n in obj.functions():
            if any("Hip3DeployAction$u20$as$u20$core..clone..Clone$GT$5clone" in name for name in names):
                require(n not in results and off == 0 and n == len(obj.section(sec)), "whole distinct bodies")
                results[n] = sha256(obj.section(sec)).hexdigest()
    require(sorted(results) == sorted([other, 6219]), "unexpected control")
    print(f"Without the map reference, {units} units:", results)
    if units == 2:
        old = Path("research/work-items/RE-005-node115-p08-hip3-deploy-clone/bodies.bin").read_bytes()
        require(results[6296] == sha256(old).hexdigest(), "p08 control not reproduced")
PY
