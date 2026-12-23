#!/usr/bin/env python3
"Tail-call check for the info-api identity scope: decoded jmp rel targets outside the scope that start an unregistered FDE."
import csv, glob, json, os, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
os.chdir(ROOT)
sys.path.insert(0, "tools")
import capstone
from elf_index import unwind_index
data = open("artifacts/node/115/hl-node", "rb").read()
secs, ents = unwind_index(data)
fs = {e["start"] for e in ents}
text = next(s for s in secs if s["name"] == ".text")
rows = list(csv.DictReader(open(Path(__file__).with_name("inventory.tsv")), delimiter="\t"))
scope = {int(r["start"], 16): int(r["end"], 16) for r in rows
         if r["ownership_class"] in ("info_api_owned", "info_api_callee_only", "info_api_vtable_slot")}
reg = set()
for f in glob.glob("research/byte-windows/*.json") + ["research/byte-windows.json"]:
    for w in json.load(open(f)).get("windows", []):
        if w.get("target") == "node115":
            reg.add(w["start"])
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
out = {}
for s, e in scope.items():
    o = text["offset"] + s - text["address"]
    for ins in md.disasm(data[o:o + e - s], s):
        if ins.mnemonic == "jmp" and ins.op_str.startswith("0x"):
            t = int(ins.op_str, 16)
            if not (s <= t < e) and t in fs and t not in scope and t not in reg:
                out.setdefault(t, set()).add(s)
print("scope FDEs:", len(scope), "unregistered out-of-scope tail-call targets:", len(out))
for t in sorted(out):
    print(hex(t), "from", " ".join(hex(x) for x in sorted(out[t])))
