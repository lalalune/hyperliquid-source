"""Static facts behind the README observations for 0x46dbba0 (run from the repository root; reads the captured ELF only)."""
import re, struct, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
ELF = ROOT / "artifacts/node/115/hl-node"
d = ELF.read_bytes(); S = sections(d)
rela = [s for s in S if s["name"] == ".rela.dyn"][0]
rel = {}
for p in range(rela["offset"], rela["offset"] + rela["size"], 24):
    va, info, add = struct.unpack_from("<QQq", d, p)
    if info & 0xffffffff == 8: rel[va] = add
def rd(va, n):
    for s in S:
        if s["address"] and s["type"] != 8 and s["address"] <= va < s["address"] + s["size"]:
            o = s["offset"] + va - s["address"]; return d[o:o + n]
slots = sorted(v for v, a in rel.items() if a == 0x46dbba0)
print("R_X86_64_RELATIVE slots holding 0x46dbba0:", [hex(v) for v in slots])
tx = [s for s in S if s["name"] == ".text"][0]; t = d[tx["offset"]:tx["offset"] + tx["size"]]
sites = []
for m in re.finditer(rb"\xff\x15", t):
    i = m.start(); va = tx["address"] + i
    disp = struct.unpack_from("<i", t, i + 2)[0]
    if va + 6 + disp in slots: sites.append(hex(va))
print("call [rip+disp] sites through those slots:", len(sites), sites)
import numpy as np
seg = np.frombuffer(t, dtype=np.uint8); idx = np.nonzero(seg[:-5] == 0xe8)[0]
rel32 = seg[idx + 1].astype(np.int64) | (seg[idx + 2].astype(np.int64) << 8) | (seg[idx + 3].astype(np.int64) << 16) | (seg[idx + 4].astype(np.int64) << 24)
rel32 = np.where(rel32 >= 2**31, rel32 - 2**32, rel32)
print("direct call rel32 sites to 0x46dbba0:", [hex(tx["address"] + int(i)) for i in idx[(tx["address"] + idx + 5 + rel32) == 0x46dbba0]])
for loc in (0x6493668, 0x64768d8):
    b = rd(loc, 24); ln, line, col = struct.unpack_from("<QII", b, 8)
    print("Location", hex(loc), rd(rel[loc], ln).decode(), line, col)
