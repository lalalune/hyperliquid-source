import sys, csv, re, collections
sys.path.insert(0, "tools")
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from byte_progress import load_registry
t = ELFFile(open("artifacts/node/115/hl-node", "rb")).get_section_by_name(".text"); d = t.data(); ta = t["sh_addr"]; mid = ta + t["sh_size"] // 2
md = Cs(CS_ARCH_X86, CS_MODE_64)
reg = set()
ws = [(int(w["start"]), int(w["end"])) for w in load_registry(".")["windows"] if w.get("target") == "node115"]
reg = {a for a, b in ws}
fd = [(int(r["start_va"], 16), int(r["end_va"], 16)) for r in csv.DictReader(open("work/index/node-115-fde.tsv"), delimiter="\t") if r["section"] == ".text"]
PRE = "push r15;push r14;push rbx;sub rsp, 0x50;mov rbx, rdi;mov r15, qword ptr [rdi];mov rax, r15;neg rax;jno"
c = collections.Counter(); ex = {}
for s, e in fd:
    ins = list(md.disasm(d[s - ta:e - ta], s))
    k = ";".join((i.mnemonic + " " + i.op_str).strip() for i in ins[:9])
    if not k.startswith(PRE.rsplit(";", 1)[0]) or ins[8].mnemonic != "jno": continue
    size = None
    txt = [(i.mnemonic, i.op_str) for i in ins]
    for j, (m, o) in enumerate(txt):
        if m == "imul" and o.startswith("rsi, r15"): size = int(o.split(",")[-1], 16); break
        if m == "shl" and o.startswith("r15,") and txt[j + 1][0] == "lea": 
            sh = int(o.split(",")[1], 0); mul = {"r15 + r15*2": 3, "r15 + r15*4": 5, "r15 + r15*8": 9}.get(txt[j + 1][1].split("[")[1].rstrip("]"), 0); size = (1 << sh) * mul; break
        if m == "shl" and o.startswith("r15,"): size = 1 << int(o.split(",")[1], 0); break
    calls = sum(1 for m, o in txt if m == "call" and not o.startswith("qword"))
    key = (e - s, size, calls, "reg" if s in reg else "free", "U" if s >= mid else "L")
    c[key] += 1; ex.setdefault(key, hex(s))
for k, n in sorted(c.items()): print(n, k, ex[k], flush=True)
