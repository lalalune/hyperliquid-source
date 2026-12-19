set -euo pipefail
p=research/work-items/RE-010-node115-dispatch-switches
out=${1:?output}/router/x86_64-unknown-linux-gnu/release/deps
mkdir -p "$out"
args=(--edition 2021 -Copt-level=3 -Coverflow-checks=yes)
rustc +1.95.0 --crate-type=rlib "${args[@]}" "$p/slots.rs" -o "$out/libslots.rlib"
rustc +1.95.0 --extern "slots=$out/libslots.rlib" "${args[@]}" "$p/roots.rs" --crate-type=bin --emit=obj -o "$out/roots.rcgu.o.rcgu.o"
out=${1:?output}/inner/x86_64-unknown-linux-gnu/release/deps
mkdir -p "$out"
python3 -B - "$out" <<'PY'
import runpy,sys
from pathlib import Path
v=runpy.run_path("research/work-items/RE-010-node115-router-mode-guard/verify.py")
d=Path(sys.argv[1])
for x in ("slots.rs","roots.rs","cases.rs"):
 (d/x).write_bytes((v["BASE"]/x).read_bytes())
(d/"dispatch_aligned.rs").write_text(v["source"]())
PY
(cd "$out"
args=(--edition 2021 -Copt-level=3 -Coverflow-checks=yes)
rustc +1.95.0 --crate-type=rlib "${args[@]}" slots.rs -o libslots.rlib
rustc +1.95.0 --extern slots=libslots.rlib "${args[@]}" roots.rs --crate-type=bin --emit=obj -o inner.rcgu.o.rcgu.o)
python3 -B - "$1" <<'PY'
from pathlib import Path
import runpy
import subprocess
import sys

layout = runpy.run_path("research/work-items/RE-010-node115-dispatch-switches/multisig-layout/link.py")
k, c = layout["k"], layout["c"]
dest = Path(sys.argv[1]).resolve() / "multi/x86_64-unknown-linux-gnu/release/deps"
dest.mkdir(parents=True, exist_ok=True)
for name, data in k.key.inputs().items():
    (dest / name).write_text(data)
subprocess.run(["rustc", "+1.95.0", *k.FLAGS, "kroot.rs", "-o", "key.rcgu.o.rcgu.o"],
               cwd=dest, check=True)
subprocess.run([*c.RUST, "-o", dest / "class.rcgu.o.rcgu.o", *c.FLAGS],
               cwd=c.PREVIOUS, check=True)
PY
