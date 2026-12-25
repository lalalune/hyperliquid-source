"""owners.py: which registered functions of #115 name each object of records.json -> owners.json and referents.tsv

Scans .text for 32-bit displacements that reach an object or a pointer slot of it in .got, and confirms each with capstone.
An object goes to the component whose functions name it most often; staking keeps ties.
"""
import bisect, collections, json, struct
from pathlib import Path
import numpy as np
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from engine import ROOT, Node
H = Path(__file__).resolve().parent
num = lambda x: int(x, 0) if isinstance(x, str) else x


def functions():
    out = {}
    for s in json.loads((ROOT / "research/byte-windows.json").read_text())["shards"]:
        for w in json.loads((ROOT / (s if isinstance(s, str) else s["path"])).read_text()).get("windows", []):
            if w.get("target") == "node115":
                a = num(w["start"] if "start" in w else w["address"])
                out[a] = (num(w["end"]) if "end" in w else a + num(w["size"])), w["component"]
    return sorted((a, e, c) for a, (e, c) in out.items())


def main():
    n = Node(); recs = json.loads((H / "records.json").read_text())["records"]; fs = functions(); starts = [f[0] for f in fs]
    want = {a: r["va"] for r in recs for a in range(r["va"], r["va"] + r["size"])}
    for slot, (kind, to) in n.rel.items():
        if kind == 8 and to in want and n.section(slot) == ".got": want[slot] = want[to]
    lo, hi, off, *_ = next(r for r in n.ranges if r[3] == ".text")
    text = np.frombuffer(n.data, dtype=np.uint8, count=hi - lo, offset=off); keys = np.array(sorted(want), dtype=np.int64)
    hits = set()
    for b in range(0, len(text) - 4, 1 << 24):
        c = text[b:b + (1 << 24) + 3].astype(np.int64); d = c[:-3] | c[1:-2] << 8 | c[2:-1] << 16 | c[3:] << 24
        d = np.where(d >= 1 << 31, d - (1 << 32), d); pos = np.arange(len(d)) + lo + b
        for extra in (0, 1, 2, 4):                      # bytes of an immediate behind the displacement
            t = d + pos + 4 + extra; i = np.searchsorted(keys, t); i[i == len(keys)] = 0
            hits.update(map(int, pos[keys[i] == t]))
    named, md = collections.defaultdict(set), Cs(CS_ARCH_X86, CS_MODE_64)
    for f in sorted({bisect.bisect_right(starts, p) - 1 for p in hits}):
        a, e, comp = fs[f]
        if f < 0: continue
        for at, size, _, ops in md.disasm_lite(n.read(a, e - a), a):
            if "[rip" in ops:
                t = at + size + int(ops.split("[rip")[1].split("]")[0].replace(" ", "") or "0", 16)
                if t in want: named[want[t]].add((comp, a))
    owners, rows = {}, []
    for r in recs:
        c = collections.Counter(x[0] for x in named[r["va"]])
        best = max(c.values(), default=0)
        top = [k for k in sorted(c) if c[k] == best]
        if len(top) == 1 and top != ["staking"]: owners[hex(r["va"])] = dict(component=top[0])
        rows.append(f"{r['va']:#x}\t{r['size']}\t{r['kind']}\t{top[0] if len(top) == 1 else 'staking'}\t" + " ".join(f"{k}:{v}" for k, v in sorted(c.items())))
    (H / "owners.json").write_text(json.dumps(owners, indent=1) + "\n")
    (H / "referents.tsv").write_text("address\tsize\tkind\tcomponent\tnaming functions by component\n" + "\n".join(rows) + "\n")
    print(len(rows), "objects,", len(owners), "for another component:", owners)


main()
