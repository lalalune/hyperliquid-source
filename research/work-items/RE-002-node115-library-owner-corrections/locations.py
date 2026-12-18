"""Count corrected trait-impl windows whose code references a panic Location in the trait crate own source."""
import json, struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
import capstone

node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
S = dict((s["name"], s) for s in sections(node))
text, relro, ro, rela = S[".text"], S[".data.rel.ro"], S[".rodata"], S[".rela.dyn"]
files = dict()
for p in range(rela["offset"], rela["offset"] + rela["size"], 24):
    va, info, add = struct.unpack_from("<QQq", node, p)
    if info & 0xffffffff != 8:
        continue
    if not (relro["address"] <= va < relro["address"] + relro["size"] - 24 and ro["address"] <= add < ro["address"] + ro["size"]):
        continue
    n = struct.unpack_from("<Q", node, relro["offset"] + va - relro["address"] + 8)[0]
    if 4 <= n <= 240:
        t = node[ro["offset"] + add - ro["address"]:ro["offset"] + add - ro["address"] + n]
        if t.endswith(b".rs"):
            files[va] = t.decode("latin1")
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
rows = [r for r in json.loads((HERE / "corrections.json").read_text()) if "literal" not in r]
count = dict()
hits = 0
for r in rows:
    body = node[text["offset"] + r["start"] - text["address"]:text["offset"] + r["end"] - text["address"]]
    seen = set()
    for a, size, m, o in md.disasm_lite(body, r["start"]):
        if "[rip + 0x" in o:
            d = a + size + int(o.split("[rip + ")[1].split("]")[0], 16)
            if d in files:
                seen.add(files[d])
    own = int(any(("/z_vendor/" + r["crate"]) in f for f in seen))
    count[r["crate"]] = count.get(r["crate"], 0) + own
    hits += own
print("LOCATIONS", len(rows), "trait-impl windows,", hits, "reference a Location in the trait crate:", sorted(count.items()))
