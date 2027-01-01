"""List every RIP-relative data reference made by the serialization codecs of the codec-closure inventory.

The 192 serialization-owned windows of inventory.tsv are disassembled from node 115 (read as data, never run)
with capstone. Each RIP-relative memory operand gives one destination. A destination is described by its
section, the .rela.dyn RELATIVE addends stored in it (for .data.rel.ro and .got), its leading bytes, and the
registered data window that covers it, if any. Writes references.tsv, or checks it without --write.
"""
import bisect
import json
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs, x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import elf_index

data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
secs = [s for s in elf_index.sections(data) if s["flags"] & 2 and s["address"]]


def section(va):
    return next((s for s in secs if s["address"] <= va < s["address"] + s["size"]), None)


def read(va, n):
    s = section(va)
    return b"" if s is None or s["type"] == 8 else data[s["offset"] + va - s["address"]:][:n]


rela = {}
for s in elf_index.sections(data):
    if s["name"] == ".rela.dyn":
        for i in range(0, s["size"], 24):
            off, info, add = struct.unpack_from("<QQq", data, s["offset"] + i)
            if info & 0xffffffff == 8:
                rela[off] = add

rows = [l.split("\t") for l in (ROOT / "research/work-items/RE-005-node115-serialization-codec-closure/inventory.tsv").read_text().splitlines()[1:]]
own = sorted((int(r[0], 16), int(r[1], 16)) for r in rows if r[6] == "serialization")
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
refs = {}
for a, b in own:
    for ins in md.disasm(read(a, b - a), a):
        for op in ins.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                refs.setdefault(ins.address + ins.size + op.mem.disp, set()).add((a, ins.mnemonic))

dw = json.loads((ROOT / "research/data-windows.json").read_text())
wins = list(dw["data_windows"])
for shard in dw["shards"]:
    wins += json.loads((ROOT / shard).read_text())["data_windows"]
cov = sorted((w["address"], w["address"] + w["size"], w["id"]) for w in wins if w.get("target") == "node115")
starts = [c[0] for c in cov]


def covered(va):
    k = bisect.bisect_right(starts, va) - 1
    return cov[k][2] if k >= 0 and cov[k][0] <= va < cov[k][1] else ""


def describe(va, name):
    if name in (".data.rel.ro", ".got"):
        slots = [rela.get(va + 8 * i) for i in range(4 if name == ".data.rel.ro" else 1)]
        return "relative " + " ".join("-" if x is None else hex(x) for x in slots) + " raw " + read(va, 24 if name == ".data.rel.ro" else 8).hex()
    raw = read(va, 48)
    text = raw.split(b"\0")[0]
    if len(text) >= 4 and all(32 <= c < 127 for c in text):
        return "text " + json.dumps(text.decode(), sort_keys=True)
    return "raw " + raw[:24].hex()


out = ["address\tsection\tusers\tmnemonics\tcovered_by\tcontents"]
for va in sorted(refs):
    s = section(va)
    name = s["name"] if s else "-"
    users = sorted(refs[va])
    out.append("\t".join([hex(va), name, " ".join(sorted({hex(u) for u, _ in users})),
                          " ".join(sorted({m for _, m in users})), covered(va), describe(va, name)]))
text = "\n".join(out) + "\n"
counts = {}
for line in out[1:]:
    f = line.split("\t")
    k = (f[1], "covered" if f[4] else "not covered")
    counts[k] = counts.get(k, 0) + 1
if "--write" in sys.argv:
    (HERE / "references.tsv").write_text(text)
def stable(t):
    return [l.split("\t")[:4] + l.split("\t")[5:] for l in t.splitlines()]


assert stable((HERE / "references.tsv").read_text()) == stable(text), "references.tsv differs outside covered_by"
print(f"{len(own)} windows, {len(refs)} distinct RIP-relative destinations")
for k in sorted(counts):
    print(f"  {k[0]:14} {k[1]:12} {counts[k]}")
