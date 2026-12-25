"""Static facts behind the README observations for 0x2666fe0 (run from the repository root; reads the captured ELF only)."""
import struct, sys
from pathlib import Path
import numpy as np
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
d = (ROOT / "artifacts/node/115/hl-node").read_bytes(); S = sections(d)
rela = [s for s in S if s["name"] == ".rela.dyn"][0]
rel = {}
for p in range(rela["offset"], rela["offset"] + rela["size"], 24):
    va, info, add = struct.unpack_from("<QQq", d, p)
    if info & 0xffffffff == 8: rel[va] = add
tx = [s for s in S if s["name"] == ".text"][0]; t = d[tx["offset"]:tx["offset"] + tx["size"]]
seg = np.frombuffer(t, dtype=np.uint8); idx = np.nonzero(seg[:-5] == 0xe8)[0]
r32 = (seg[idx + 1].astype(np.int64) | (seg[idx + 2].astype(np.int64) << 8) | (seg[idx + 3].astype(np.int64) << 16) | (seg[idx + 4].astype(np.int64) << 24))
r32 = np.where(r32 >= 2**31, r32 - 2**32, r32); dst = tx["address"] + idx + 5 + r32
for f in (0x2666fe0, 0x2360db0, 0x26d1ec0):
    print("direct call rel32 sites to", hex(f), ":", [hex(tx["address"] + int(i)) for i in idx[dst == f]])
print("slots holding 0x2666fe0:", [hex(v) for v, a in rel.items() if a == 0x2666fe0])
ins = 0x2667112; o = tx["offset"] + ins - tx["address"]
assert d[o:o + 2] == bytes([0xff, 0x15]); slot = ins + 6 + struct.unpack_from("<i", d, o + 2)[0]
print("call [rip] at 0x2667112 reads slot", hex(slot), "R_X86_64_RELATIVE ->", hex(rel[slot]))
