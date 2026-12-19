"""Find the callers of node 115 functions reached through the GOT: the R_X86_64_RELATIVE slots whose addend is the
function start, then the RIP-relative instructions that read each slot. Static reading only; run from a checkout.
callers.py START..."""
import bisect, struct, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools"))
import numpy as np
from elf_index import sections
from fde_extents import fde_extents

D = (ROOT / "artifacts/node/115/hl-node").read_bytes()
S = {s["name"]: s for s in sections(D)}
t = S[".text"]; r = S[".rela.dyn"]
F = sorted((f["start"], f["end"]) for f in fde_extents(D)[1] if f["section"] == ".text"); st = [a for a, _ in F]
tx = np.frombuffer(D[t["offset"]:t["offset"] + t["size"]], dtype=np.uint8); n = len(tx) - 4
v = tx[:n].astype(np.int64) | tx[1:n + 1].astype(np.int64) << 8 | tx[2:n + 2].astype(np.int64) << 16 | tx[3:n + 3].astype(np.int64) << 24
dest = np.where(v >= 2 ** 31, v - 2 ** 32, v) + np.arange(n) + 4 + t["address"]
for a in sys.argv[1:]:
    va = int(a, 16)
    for i in range(r["offset"], r["offset"] + r["size"], 24):
        off, info, add = struct.unpack_from("<QQq", D, i)
        if info == 8 and add == va:
            for j in np.nonzero(dest == off)[0]:
                at = t["address"] + int(j); op = D[t["offset"] + int(j) - 2:t["offset"] + int(j)].hex()
                k = bisect.bisect_right(st, at) - 1
                print(f"{a}: GOT slot {off:#x}; read by opcode {op} at {at - 2:#x} in FDE {F[k][0]:#x} ({F[k][1] - F[k][0]} bytes)")
