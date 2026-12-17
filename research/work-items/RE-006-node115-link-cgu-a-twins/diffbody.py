"""MIT. Best structural diff of any built Slab::link body against one node #115 FDE (helper of variants.sh)."""
import glob
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("lv", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
tdir, addr = sys.argv[1], int(sys.argv[2], 16)
data, text, ends = v.census.load_target()
tgt = v.norm(v.insns(v.census.tbytes(data, text, addr, ends[addr]), 0), True)
best = None
for p in sorted(glob.glob(tdir + "/x86_64-unknown-linux-gnu/release/deps/*.rcgu.o")):
    raw = open(p, "rb").read()
    if raw[:4] != b"\x7fELF" or "hl_re006_ob_" not in p:
        continue
    for syms, body, rels in v.census.object_functions(raw):
        if any("4link17" in s and "Slab" in s for s in syms):
            d = v.ndiff(tgt, v.norm(v.insns(body, 0), True))
            if best is None or d < best[0]:
                best = (d, len(body))
print("structural_diff_lines=%s body_size=%s" % best if best else "no link body")
