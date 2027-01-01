"""RE-001: multi-level exclusive direct-call closure of component windows (partial).

Extends closure.py. Seeds are the aligned first-party exact windows of one component that
start an FDE. An uncompared FDE extent of residual.tsv joins the closure of component C when
(a) it is the target of a direct call/jmp rel32 decoded in a seed or in an earlier member, and
(b) every raw E8/E9 rel32 site in .text whose destination is that extent lies inside some FDE,
is an instruction boundary of that FDE, and that FDE is a seed of C, an earlier member, or the
extent itself (self-recursion; at least one other caller is still required).
A site outside every FDE, or inside an FDE that is not C-owned, blocks the extent. The rule
is applied to a fixpoint; the level is the iteration that admitted the extent (level 1 equals
the sole-component targets of closure.py, plus extents whose other callers were admitted
earlier in the same pass). Raw sites that are not instruction boundaries are
ignored, as in closure.py.

Inference, not identity: indirect callers (vtables, fn pointers, tail calls through
registers) are invisible, so an exclusive extent may still be reached from elsewhere, and a
dependency generic instantiated only for C is admitted like first-party code.
"""
import argparse, bisect, collections, csv, hashlib, importlib.util, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load(name, file):
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, HERE / file)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.modules[name] = mod
    return sys.modules[name]


closure = _load("re001_direct_call_closure", "closure.py")
paths = _load("re001_direct_call_closure_paths", "paths.py")
ROOT, LEDGER, ledger, fde_extents, capstone = closure.ROOT, closure.LEDGER, closure.ledger, closure.fde_extents, closure.capstone


def location_labels(data, vas):
    secs = paths.sections(data)
    text, relro, rela = secs[".text"], secs[".data.rel.ro"], secs[".rela.dyn"]
    relative = {}
    for o in range(rela[4], rela[4] + rela[5], 24):
        roff, info, addend = struct.unpack_from("<QQq", data, o)
        if info & 0xFFFFFFFF == 8:
            relative[roff] = addend
    loaded = [h for h in secs.values() if h[3] and h[1] != 8]

    def read(va, n):
        for h in loaded:
            if h[3] <= va and va + n <= h[3] + h[5]:
                return data[h[4] + va - h[3]:h[4] + va - h[3] + n]
        return None

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = {}
    for va, n in vas:
        code = data[text[4] + va - text[3]:text[4] + va - text[3] + n]
        found = set()
        for i in md.disasm(code, va):
            for op in i.operands:
                if op.type != capstone.x86.X86_OP_MEM or op.mem.base != capstone.x86.X86_REG_RIP:
                    continue
                slot = i.address + i.size + op.mem.disp
                if not (relro[3] <= slot < relro[3] + relro[5]) or slot not in relative:
                    continue
                length = struct.unpack("<Q", read(slot + 8, 8))[0]
                raw = read(relative[slot], length) if 0 < length < 512 else None
                try:
                    txt = raw.decode() if raw else ""
                except UnicodeDecodeError:
                    txt = ""
                if txt.endswith(".rs"):
                    found.add(txt)
        out[va] = (paths.label(sorted({paths.path_class(x) for x in found})), sorted(found))
    return out


def build():
    data = (ROOT / ledger.TARGET).read_bytes()
    if hashlib.sha256(data).hexdigest() != ledger.SHA256:
        sys.exit("node 115 artifact digest mismatch")
    base, off, size = closure.text_section(data)
    windows = ledger.load_projection()["windows"]
    wend = {w["start"]: w["end"] for w in windows}
    with open(LEDGER / "residual.tsv", newline="") as fh:
        residual = {int(r["start_va"], 16): int(r["size"]) for r in csv.DictReader(fh, delimiter="\t")}
    _, ordered, _ = fde_extents(data)
    fdes = sorted((f["start"], f["end"]) for f in ordered if f["section"] == ".text")
    fstarts = [a for a, _ in fdes]
    fend = dict(fdes)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def body(a, b):
        return data[a - base + off:b - base + off]

    seeds = collections.defaultdict(set)
    for w in windows:
        if "component" in w and "source" in w and w["source"].get("length", w["end"] - w["start"]) == w["end"] - w["start"]:
            if w["start"] in fend:
                seeds[w["component"]].add(w["start"])

    blob = data[off:off + size]
    sites = collections.defaultdict(list)
    for opcode in (b"\xe8", b"\xe9"):
        p = blob.find(opcode)
        while p != -1:
            if p + 5 <= size:
                dst = base + p + 5 + struct.unpack_from("<i", blob, p + 1)[0]
                if dst in residual:
                    sites[dst].append(base + p)
            p = blob.find(opcode, p + 1)

    insns, callees = {}, {}

    def decode(f):
        if f not in insns:
            b, t = set(), set()
            for i in md.disasm(body(f, fend[f]), f):
                b.add(i.address)
                if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x"):
                    t.add(int(i.op_str, 16))
            insns[f], callees[f] = b, t
        return insns[f], callees[f]

    def callers(dst):
        out, blocked = set(), 0
        for site in sites[dst]:
            k = bisect.bisect_right(fstarts, site) - 1
            if k < 0 or not fdes[k][0] <= site < fdes[k][1]:
                blocked += 1
                continue
            if site in decode(fdes[k][0])[0]:
                out.add(fdes[k][0])
        return out, blocked

    member = {}
    per = {}
    for comp in sorted(seeds):
        mine = set(seeds[comp])
        frontier = set(mine)
        level, levels = 0, []
        while frontier:
            level += 1
            cand = set()
            for f in frontier:
                cand |= {d for d in decode(f)[1] if d in residual and d not in mine}
            new = set()
            pending = set(cand)
            changed = True
            while changed:
                changed = False
                for d in sorted(pending):
                    cs, blocked = callers(d)
                    cs.discard(d)
                    if not blocked and cs and cs <= (mine | new):
                        new.add(d)
                        pending.discard(d)
                        changed = True
            for d in new:
                if d in member:
                    sys.exit("extent admitted twice: " + hex(d))
                member[d] = (comp, level)
            levels.append({"level": level, "extents": len(new), "bytes": sum(residual[d] for d in new)})
            mine |= new
            frontier = new
        levels = [l for l in levels if l["extents"]]
        per[comp] = {"seed_windows": len(seeds[comp]),
                     "exclusive_extents": sum(l["extents"] for l in levels),
                     "exclusive_bytes": sum(l["bytes"] for l in levels),
                     "max_level": max([l["level"] for l in levels] or [0]),
                     "levels": levels}
    labels = location_labels(data, [(d, residual[d]) for d in member])
    rows = [{"va": hex(d), "size": residual[d], "component": c, "level": lv,
             "label": labels[d][0], "paths": labels[d][1]}
            for d, (c, lv) in sorted(member.items())]
    for comp in per:
        lab = collections.defaultdict(lambda: [0, 0])
        for r in rows:
            if r["component"] == comp:
                lab[r["label"]][0] += 1
                lab[r["label"]][1] += r["size"]
        per[comp]["by_location_label"] = {k: {"extents": v[0], "bytes": v[1]} for k, v in sorted(lab.items())}
    summary = {"ledger_registry": json.loads((LEDGER / "summary.json").read_text())["registry"],
               "target": {"path": ledger.TARGET, "sha256": ledger.SHA256},
               "rule": "exclusive direct-call fixpoint; see levels.py docstring",
               "exclusive_extents": len(rows), "exclusive_bytes": sum(r["size"] for r in rows),
               "level1_extents": sum(1 for r in rows if r["level"] == 1),
               "components": per}
    return summary, rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    summary, rows = build()
    out = {"levels-summary.json": (json.dumps(summary, indent=1, sort_keys=True) + chr(10)).encode(),
           "levels.json": (json.dumps(rows, indent=1, sort_keys=True) + chr(10)).encode()}
    if a.write:
        for n, b in out.items():
            (HERE / n).write_bytes(b)
        print("written")
        return
    bad = [n for n, b in out.items() if (HERE / n).read_bytes() != b]
    if bad:
        sys.exit("mismatch: " + ", ".join(bad))
    print("levels.py: OK", summary["exclusive_extents"], "exclusive extents,", summary["exclusive_bytes"], "B")


if __name__ == "__main__":
    main()
