"""Normalized instruction diff of one #115 FDE body against a harness symbol (usage: bdiff.py <tgt_hex> <bin> <sym-suffix> <n>). MIT."""
import sys, subprocess, difflib, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import census as C
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
T = (C.ROOT / C.TARGET).read_bytes()
tt, _, _, tf = C.load_node115_elf(T)
ta = int(sys.argv[1], 16); tb = T[tt["offset"] + ta - tt["address"]: tt["offset"] + tf[ta] - tt["address"]]
binp, pat = sys.argv[2], sys.argv[3]
B = open(binp, "rb").read(); bt, _, _, _ = C.load_node115_elf(B)
for l in subprocess.run(["nm", "-S", "-C", binp], capture_output=True, text=True).stdout.splitlines():
    p = l.split(None, 3)
    if len(p) == 4 and p[2] in "tT" and p[3].endswith(pat): a, sz = int(p[0], 16), int(p[1], 16); break
ob = B[bt["offset"] + a - bt["address"]: bt["offset"] + a + sz - bt["address"]]
md = Cs(CS_ARCH_X86, CS_MODE_64)
def norm(b): return [i.mnemonic + " " + re.sub(r"0x[0-9a-f]+", "N", i.op_str) for i in md.disasm(b, 0)]
A, Bn = norm(ob), norm(tb)
print(len(ob), len(tb), len(A), len(Bn))
sm = difflib.SequenceMatcher(None, A, Bn, autojunk=False); n = 0
for op, a1, a2, b1, b2 in sm.get_opcodes():
    if op != "equal":
        n += 1
        if n <= int(sys.argv[4]): print(op, a1, b1, "| ours:", A[a1:a2][:5], "| tgt:", Bn[b1:b2][:5])
print("ratio", round(sm.ratio(), 4), "blocks", n)
