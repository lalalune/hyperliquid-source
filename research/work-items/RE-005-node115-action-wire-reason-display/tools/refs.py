"""Print the RIP-relative references (call, jmp, lea, mov) of node 115 code to each START, with the FDE that holds
each reference. Static reading only; run from a checkout. refs.py START..."""
import bisect, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools"))
import numpy as np
from elf_index import sections
from fde_extents import fde_extents

D = (ROOT / "artifacts/node/115/hl-node").read_bytes()
t = [s for s in sections(D) if s["name"] == ".text"][0]
F = sorted((f["start"], f["end"]) for f in fde_extents(D)[1] if f["section"] == ".text"); st = [a for a, _ in F]
tx = np.frombuffer(D[t["offset"]:t["offset"] + t["size"]], dtype=np.uint8); n = len(tx) - 4
v = tx[:n].astype(np.int64) | tx[1:n + 1].astype(np.int64) << 8 | tx[2:n + 2].astype(np.int64) << 16 | tx[3:n + 3].astype(np.int64) << 24
dest = np.where(v >= 2 ** 31, v - 2 ** 32, v) + np.arange(n) + 4 + t["address"]
for a in sys.argv[1:]:
    for j in np.nonzero(dest == int(a, 16))[0]:
        at = t["address"] + int(j); op = D[t["offset"] + int(j) - 2:t["offset"] + int(j)].hex()
        k = bisect.bisect_right(st, at) - 1
        print(f"{a}: displacement at {at:#x} after bytes {op} in FDE {F[k][0]:#x} ({F[k][1] - F[k][0]} bytes)")
