"""Row-side observations for 0x529ae80 (collect_seq called by 0x5ab0a20): direct callees, two-level call tree marks and the
str literals that the body passes to the rmp str writer 0x57cf860 together with their constant lengths. Static only."""
import sys
from pathlib import Path
import capstone
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
from dispatch import Target

ROOT = 0x529AE80
t = Target()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
body = t.body(ROOT)
print("collect_seq", hex(ROOT), len(body), "B")
ins = list(md.disasm(body, ROOT))
lits = []
for k, i in enumerate(ins):
    if i.mnemonic == "call" and i.op_str == "0x57cf860":
        lea = [x for x in ins[max(0, k - 4):k] if x.mnemonic == "lea" and x.op_str.startswith("rsi, [rip")]
        mov = [x for x in ins[max(0, k - 4):k] if x.mnemonic == "mov" and x.op_str.startswith("edx, ")]
        if lea and mov:
            a = lea[-1].address + lea[-1].size + int(lea[-1].op_str.split("rip ")[1].rstrip("]").replace(" ", ""), 16)
            n = int(mov[-1].op_str.split(", ")[1], 16)
            lits.append((hex(i.address), hex(a), t.read(a, n).decode()))
print("str writer literals", lits)
seen = {ROOT: 0}
fr = [ROOT]
for d in range(2):
    nx = []
    for a in fr:
        if a not in t.fdes:
            continue
        b = t.body(a)
        for i in md.disasm(b, a):
            if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x"):
                x = int(i.op_str, 16)
                if not (a <= x < a + len(b)) and x not in seen:
                    seen[x] = d + 1
                    nx.append(x)
    fr = nx
print("tree size (2 levels)", len(seen))
marks = dict([(0x57ceba0, "rmp array header"), (0x57d00b0, "rmp write_uint"), (0x57cf860, "rmp str writer"), (0x4e380c0, "rmp f64 writer"), (0x5320910, "Address writer")])
for a, n in marks.items():
    print(" ", hex(a), n, "reached" if a in seen else "not reached")
