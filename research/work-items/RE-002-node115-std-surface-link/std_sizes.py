"""std_sizes.py BUILD: lengths of two allocating std functions in the node, in BUILD and in the published sysroot."""
import subprocess, sys
from pathlib import Path
from relnode import Node
from relobj import members, strip
NAMES = {"_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeNtNtNtCsjrHSEGnQ3l9_3std2io5error5ErrorEBM_": 0x5c74b90,
         "_RNvMs4_NtCslNYArtu3iFV_5alloc7raw_vecNtB5_11RawVecInner11finish_growB7_": 0x141e0e0}
root = subprocess.run(["rustc", "+1.95.0", "--print", "sysroot"], capture_output=True, text=True, check=True).stdout.strip()
pub = [p for c in ("std", "alloc") for p in Path(root, "lib/rustlib/x86_64-unknown-linux-gnu/lib").glob(f"lib{c}-*.rlib")]
node = Node()
for name, va in NAMES.items():
    size = lambda paths: sorted({len(b) for p in paths for o in members(p) for _, n, b, _ in o.funcs() if strip(n) == name})
    print(name, "build", size([sys.argv[1]]), "published", size(pub), "node", node.fde[va] - va)
