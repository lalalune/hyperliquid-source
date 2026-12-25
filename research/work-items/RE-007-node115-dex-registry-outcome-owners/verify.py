#!/usr/bin/env python3
"""Type-backed owners of the outcome-deployment windows registered under dex-registry (node #115, issue #3920).

Static reads of the ELF only (sections, R_X86_64_RELATIVE relocations, capstone).  No execution.
For every registered dex-registry window whose label names an outcome or question type it resolves the
type from the binary, two ways:
  V. a VARIANTS slice (&[&str] in .data.rel.ro) loaded inside the window: the type name is the string
     loaded next to another load of the same slice (deserialize_enum(name, VARIANTS, ..));
  F. the window's own field-key strings (lea + length) equal, as a set, the first n entries of a
     FIELDS slice that code loads; the type name is the string loaded next to that slice
     (deserialize_struct(name, FIELDS, ..)).
Only loads of the slice with the count n as a mov immediate within 64 bytes count (so a longer
slice that merely starts with the same names does not), and the name is the type-name load nearest
to each such load.
A name counts only if it is a type of RE-001 type-owners.tsv; the owner is that table's owner.
  C. otherwise, the direct callers (rel32 call/jmp) that lie in registered first-party windows (no
     dependency tag) all belong to one component, iterated to a fixpoint over the unresolved rows.
  G. otherwise, walk up at most four levels of direct callers through functions that are not registered
     first-party windows (dependency-tagged or unregistered generic code, FDE extents from tools/fde_extents.py);
     the first level that reaches registered first-party windows decides when they all belong to one component.
  R. otherwise, a reviewed reference chain (CHAINS): every hop must be the only function whose decoded
     instructions reference the one below it (rel32 call/jmp, rip-relative operands, and call/jmp through a
     .got slot whose R_X86_64_RELATIVE addend is that function), and the top must be a registered first-party
     window whose RE-001 owner row is proved by its own source Location.
Run: python3 verify.py [--write]   (--write rewrites decisions.json)
"""
import bisect, collections, json, re, struct, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
TYPES = ROOT / "research/work-items/RE-001-node115-function-owners/type-owners.tsv"
LABEL = re.compile(r"outcome|question", re.I)
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves"))
from owner_moves import before, types_before  # noqa: E402  owners and types before that packet moved them

elf = ELFFile(open(NODE, "rb"))
text, ro, dr = (elf.get_section_by_name(n) for n in (".text", ".rodata", ".data.rel.ro"))
T0, TB = text["sh_addr"], text.data()
R0, RB = ro["sh_addr"], ro.data()
D0, DB = dr["sh_addr"], dr.data()
REL = {}
rd = elf.get_section_by_name(".rela.dyn").data()
for i in range(0, len(rd), 24):
    off, info, add = struct.unpack_from("<QQq", rd, i)
    if info & 0xffffffff == 8:
        REL[off] = add
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
IDENT = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")


def pair(a):
    p = REL.get(a)
    if p is None or not R0 <= p < R0 + len(RB) or not D0 <= a < D0 + len(DB) - 16:
        return None
    n = struct.unpack_from("<Q", DB, a + 8 - D0)[0]
    s = RB[p - R0:p - R0 + n] if 0 < n < 64 else b""
    return s.decode() if s and IDENT.fullmatch(s) else None


def slice_at(a, n):
    out = [pair(a + 16 * i) for i in range(n)]
    return out if all(out) else None


def leas(lo, hi):
    ins = list(CS.disasm(TB[lo - T0:hi - T0], lo))
    out = []
    for k, i in enumerate(ins):
        if i.mnemonic == "lea" and "rip" in i.op_str:
            m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", i.op_str)
            x = i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            n = None
            for j in ins[k + 1:k + 5]:
                mj = re.match(r"[a-z0-9]+, (0x[0-9a-f]+|[0-9]+)$", j.op_str)
                if j.mnemonic == "mov" and mj:
                    n = int(mj.group(1), 0)
                    break
            out.append((i.address, x, n))
    return out


TY = {}
for f in types_before(line.split("\t") for line in TYPES.read_text().splitlines()[1:]):
    TY[f[0]] = (f[1], f[2])
BYLEN = sorted(TY, key=len, reverse=True)


def type_name(x, n):
    if not R0 <= x < R0 + len(RB):
        return None
    if n and 0 < n < 64:
        s = RB[x - R0:x - R0 + n].decode("latin1")
        return (s, "exact") if s in TY else None
    b = RB[x - R0:x - R0 + 64]
    for t in BYLEN:
        if b.startswith(t.encode()):
            return (t, "prefix")
    return None


refs = collections.defaultdict(list)
for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", TB):
    i = m.start()
    x = T0 + i + 7 + struct.unpack_from("<i", TB, i + 3)[0]
    if D0 <= x < D0 + len(DB) and x in REL:
        refs[x].append(T0 + i)


def names_for(slice_addr, n):
    found = collections.Counter()
    for h in refs[slice_addr]:
        if not any(i.mnemonic == "mov" and re.search(r", (%d|%s)$" % (n, hex(n)), i.op_str)
                   for i in CS.disasm(TB[h - 64 - T0:h + 64 - T0], h - 64)):
            continue
        near = [(abs(a - h), type_name(x, k)) for a, x, k in leas(h - 64, h + 64)]
        near = sorted((d, r) for d, r in near if r)
        if near:
            found[near[0][1]] += 1
    return found


sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-function-owners"))
from moved import restore  # noqa: E402  owners before recorded moves, so moved rows stay in the table

W = []
for fn in sorted((ROOT / "research/byte-windows").glob("*.json")):
    for w in restore(before(json.loads(fn.read_text()).get("windows", []))):
        if w.get("target") == "node115" and w.get("component") == "dex-registry" and LABEL.search(w["label"]) \
                and "Hip3" not in w["label"]:
            W.append((fn.name, w))
# A pinned row that a later packet replaced is still derived, from its own extent and label.
have = {w["id"] for _, w in W}
W += [(r["shard"], {k: r[k] for k in ("id", "start", "end", "label")})
      for r in json.loads((HERE / "decisions.json").read_text())["rows"] if r["id"] not in have]
W.sort(key=lambda t: t[1]["start"])

rows = []
for shard, w in W:
    s, e = w["start"], w["end"]
    L = leas(s, e)
    how, cand = None, collections.Counter()
    variants = [(x, n) for a, x, n in L if x in REL and n and slice_at(x, n)]
    keys = set()
    for a, x, n in L:
        if R0 <= x < R0 + len(RB) and n and 0 < n < 64:
            b = RB[x - R0:x - R0 + n]
            if re.fullmatch(rb"[a-z][A-Za-z0-9]*", b):
                keys.add(b.decode())
    evidence = ""
    if variants:
        x, n = variants[0]
        how = "V"
        cand = names_for(x, n)
        evidence = "VARIANTS %#x x%d [%s]" % (x, n, ", ".join(slice_at(x, n)))
    elif len(keys) >= 2:
        fits = []
        for x in refs:
            first = pair(x)
            if first is None or first not in keys:
                continue
            sl = slice_at(x, len(keys))
            if sl and set(sl) == keys:
                fits.append(x)
        how = "F"
        for x in fits:
            cand += names_for(x, len(keys))
        evidence = "FIELDS %s = {%s}" % (",".join("%#x" % x for x in fits) or "none", ", ".join(sorted(keys)))
    names = sorted({t for t, _ in cand})
    kinds = sorted({k for _, k in cand})
    if len(names) == 1 and TY[names[0]][0].startswith("component:"):
        owner = TY[names[0]][0].split(":", 1)[1]
        decision = "move" if owner != "dex-registry" else "keep"
    else:
        owner, decision = None, "unresolved"
    rows.append({"id": w["id"], "shard": shard, "start": s, "end": e, "label": w["label"], "method": how,
                 "evidence": evidence, "type": names, "name_match": kinds,
                 "type_basis": [TY[t][1] for t in names], "owner": owner, "decision": decision})


REGW = []
for fn in sorted((ROOT / "research/byte-windows").glob("*.json")):
    for w in before(json.loads(fn.read_text()).get("windows", [])):
        if w.get("target") == "node115":
            REGW.append((w["start"], w["end"], w["component"], w.get("dependency", "")))
REGW.sort()
RSTART = [w[0] for w in REGW]


def window_of(a):
    i = bisect.bisect_right(RSTART, a) - 1
    return REGW[i] if i >= 0 and REGW[i][0] <= a < REGW[i][1] else None


open_rows = {r["start"]: r for r in rows if r["decision"] == "unresolved"}
callers = collections.defaultdict(set)
for m in re.finditer(rb"[\xe8\xe9]", TB[:-4]):
    i = m.start()
    x = T0 + i + 5 + struct.unpack_from("<i", TB, i + 1)[0]
    if x in open_rows:
        w = window_of(T0 + i)
        callers[x].add((w[0], w[2], w[3]) if w else (None, "open", ""))
decided = {}
changed = True
while changed:
    changed = False
    for x, r in open_rows.items():
        if x in decided:
            continue
        comps = set()
        for c, comp, dep in callers[x]:
            if c == x or dep or comp == "open":
                continue
            if c in open_rows:
                comp = decided.get(c, "?")
            comps.add(comp)
        if len(comps) == 1 and "?" not in comps:
            decided[x] = comps.pop()
            changed = True
for x, r in open_rows.items():
    r["callers"] = sorted("%#x:%s%s" % (c, comp, "/" + dep if dep else "") for c, comp, dep in callers[x] if c)
    if x in decided and decided[x] != "dex-registry":
        r["method"], r["owner"], r["decision"] = "C", decided[x], "move"
        r["evidence"] = (r["evidence"] + "; " if r["evidence"] else "") + "callers " + ", ".join(r["callers"])
    elif x in decided:
        r["evidence"] = (r["evidence"] + "; " if r["evidence"] else "") + "callers " + ", ".join(r["callers"])
        r["decision"], r["owner"] = "keep", "dex-registry"


left = {x: r for x, r in open_rows.items() if r["decision"] == "unresolved"}
if left:
    import numpy as np
    sys.path.insert(0, str(ROOT / "tools"))
    import fde_extents  # noqa: E402
    _, fdes, _ = fde_extents.fde_extents(NODE.read_bytes())
    FS = np.array(sorted(f["start"] for f in fdes if f["section"] == ".text"), dtype=np.int64)
    FE = np.array([f["end"] for f in sorted((f for f in fdes if f["section"] == ".text"), key=lambda f: f["start"])], dtype=np.int64)
    tb = np.frombuffer(TB, dtype=np.uint8)
    pos = np.nonzero((tb[:-4] == 0xe8) | (tb[:-4] == 0xe9))[0].astype(np.int64)
    rel = (tb[pos + 1].astype(np.int64) | (tb[pos + 2].astype(np.int64) << 8) | (tb[pos + 3].astype(np.int64) << 16)
           | (tb[pos + 4].astype(np.int64) << 24))
    rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
    tgt = T0 + pos + 5 + rel
    ok = np.isin(tgt, FS)
    site, tgt = T0 + pos[ok], tgt[ok]
    k = np.searchsorted(FS, site, side="right") - 1
    inside = (k >= 0) & (site < FE[np.maximum(k, 0)])
    graph = collections.defaultdict(set)
    for c, t in zip(FS[k[inside]].tolist(), tgt[inside].tolist()):
        graph[t].add(c)
    regs = {w[0]: w for w in REGW}

    def first_party(f):
        w = regs.get(f)
        if w and not w[3]:
            return decided.get(f, w[2]) if f not in open_rows or open_rows[f]["decision"] != "unresolved" else None
        return None

    for x, r in sorted(left.items()):
        frontier, seen, found, depth = {x}, {x}, set(), 0
        while frontier and not found and depth < 4:
            depth += 1
            nxt = set()
            for f in frontier:
                for c in graph.get(f, ()):
                    if c in seen:
                        continue
                    seen.add(c)
                    comp = first_party(c)
                    if comp:
                        found.add(comp)
                    else:
                        nxt.add(c)
            frontier = nxt
        r["generic_walk"] = {"levels": depth, "owners": sorted(found)}
        if len(found) == 1 and found != {"dex-registry"}:
            r["method"], r["owner"], r["decision"] = "G", found.pop(), "move"
            decided[x] = r["owner"]
            r["evidence"] = (r["evidence"] + "; " if r["evidence"] else "") + "generic-caller walk %d levels" % depth
        elif found == {"dex-registry"}:
            r["decision"], r["owner"] = "keep", "dex-registry"


CHAINS = {
    0x2f17210: [0x2a3a2c0, 0x29dcc70, 0x2979280],
    0x2f173b0: [0x2a3ceb0, 0x29c7e40, 0x2979e70],
}
left = [r for r in rows if r["decision"] == "unresolved" and r["start"] in CHAINS]
if left:
    import gzip
    import numpy as np
    sys.path.insert(0, str(ROOT / "tools"))
    import fde_extents  # noqa: E402
    _, fdes, _ = fde_extents.fde_extents(NODE.read_bytes())
    FX = sorted((f["start"], f["end"]) for f in fdes if f["section"] == ".text")
    FXS = [f[0] for f in FX]
    slot_of = {}
    for i in range(0, len(rd) - 23, 24):
        off, info, add = struct.unpack_from("<QQq", rd, i)
        if info & 0xffffffff == 8:
            slot_of.setdefault(add, []).append(off)
    tb = np.frombuffer(TB, dtype=np.uint8).astype(np.int64)
    d32 = tb[:-3] | (tb[1:-2] << 8) | (tb[2:-1] << 16) | (tb[3:] << 24)
    d32 = np.where(d32 >= 1 << 31, d32 - (1 << 32), d32)
    rip = T0 + np.arange(len(d32)) + 4 + d32

    def fn_of(a):
        i = bisect.bisect_right(FXS, a) - 1
        return FX[i][0] if i >= 0 and FX[i][0] <= a < FX[i][1] else None

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def decoded(f, site, x):
        e = FX[bisect.bisect_right(FXS, f) - 1][1]
        for i in md.disasm(TB[f - T0:e - T0], f):
            if i.address < site < i.address + i.size:
                for o in i.operands:
                    if o.type == capstone.x86.X86_OP_IMM and o.imm == x:
                        return True
                    if o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP \
                            and i.address + i.size + o.mem.disp == x:
                        return True
                return False
        return False

    def referrers(t):
        out = set()
        for x in [t] + slot_of.get(t, []):
            for p in np.nonzero(rip == x)[0].tolist():
                f = fn_of(T0 + p)
                if f is None or decoded(f, T0 + p, x):
                    out.add(f)
        return out

    proved = {}
    with gzip.open(ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz", "rt") as fh:
        for line in fh:
            p = line.rstrip(chr(10)).split(chr(9))
            if len(p) > 7 and p[4] == "proved" and p[6] == "own-location":
                proved[int(p[0], 16)] = (p[5], p[7])
    regs = {w[0]: w for w in REGW}
    for r in left:
        hops, below, ok = [], r["start"], True
        for f in CHAINS[r["start"]]:
            got = referrers(below)
            hops.append("%#x<-%s" % (below, ",".join("%#x" % g if g else "?" for g in sorted(got, key=lambda g: g or 0))))
            ok = ok and got == {f}
            below = f
        top = CHAINS[r["start"]][-1]
        w = regs.get(top)
        own = proved.get(top)
        ok = ok and w is not None and not w[3] and own is not None and own[0] == "component:" + w[2]
        r["chain"] = hops + ["top %#x %s %s" % (top, w[2] if w else "unregistered", own[1] if own else "no proved Location")]
        if ok and w[2] != "dex-registry":
            r["method"], r["owner"], r["decision"] = "R", w[2], "move"
            r["evidence"] = (r["evidence"] + "; " if r["evidence"] else "") + "reference chain " + "; ".join(r["chain"])

for r in rows:
    print("%#x %5d %-10s %-6s %-34s %s | %s" % (r["start"], r["end"] - r["start"], r["decision"], r["method"] or "-",
          ",".join(r["type"]) or "-", r["owner"] or "-", r["evidence"][:150]))
summ = collections.Counter()
for r in rows:
    summ[(r["decision"], r["owner"])] += r["end"] - r["start"]
cnt = collections.Counter((r["decision"], r["owner"]) for r in rows)
for k in sorted(summ, key=str):
    print("SUMMARY %-10s %-12s windows %3d bytes %6d" % (k[0], k[1], cnt[k], summ[k]))
TOKEN = re.compile(r"\b(?!JSON\b|RMP\b|MessagePack\b)[A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*\b")


def new_label(r):
    rest = r["label"]
    if not r["type"]:
        for p in ("l1/dex_registry ", "dex-registry dex-registry ", "dex-registry "):
            if rest.startswith(p):
                rest = rest[len(p):]
                break
        return r["owner"] + " " + rest
    for p in ("l1/dex_registry ", "dex-registry dex-registry ", "dex-registry "):
        if rest.startswith(p):
            rest = rest[len(p):]
            break
    if TOKEN.search(rest):
        rest = TOKEN.sub(r["type"][0], rest, count=1)
    else:
        rest = r["type"][0] + " " + rest
    return r["owner"] + " " + rest


if "--apply" in sys.argv:
    todo = {r["id"]: r for r in json.loads((HERE / "decisions.json").read_text())["rows"] if r["decision"] == "move"}
    for shard in sorted({r["shard"] for r in todo.values()}):
        fn = ROOT / "research/byte-windows" / shard
        raw = fn.read_text()
        d = json.loads(raw)
        for w in d["windows"]:
            r = todo.get(w["id"])
            if r and w["component"] == "dex-registry":
                w["label"], w["component"] = new_label(r), r["owner"]
                print("moved %s -> %s: %s" % (w["id"], w["component"], w["label"][:90]))
        fn.write_text(json.dumps(d, separators=(",", ":"), ensure_ascii=False) + ("\n" if raw.endswith("\n") else ""))
    sys.exit(0)
doc = {"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "rows": rows}
path = HERE / "decisions.json"
if "--write" in sys.argv:
    path.write_text(json.dumps(doc, indent=1) + "\n")
    print("wrote decisions.json")
    sys.exit(0)
old = json.loads(path.read_text())
pinned = {r["id"]: (r["type"], r["owner"]) for r in old["rows"]}
print("rows %d (pinned %d)" % (len(rows), len(old["rows"])))
live = {r["id"]: (r["type"], r["owner"]) for r in rows}
moved = {i for i, (t, o) in pinned.items() if o and o != "dex-registry"}
bad = [i for i in pinned if live.get(i) != pinned[i]]
now = {}
for fn in (ROOT / "research/byte-windows").glob("*.json"):
    for w in json.loads(fn.read_text()).get("windows", []):
        row = w
        while row:  # a row that replaced a moved one keeps it as prior_candidate; its own owner counts
            if row.get("id") in moved:
                now[row["id"]] = w["component"]
            row = row.get("prior_candidate")
for i in sorted(moved):
    if now.get(i) != pinned[i][1]:
        bad.append(i)
        print("NOT MOVED", i, now.get(i), "want", pinned[i][1])
print("moved windows registered under their type owner: %d of %d" % (sum(now.get(i) == pinned[i][1] for i in moved), len(moved)))
print("pinned %d, live %d, changed %d" % (len(pinned), len(live), len(bad)))
print("RESULT PASS" if not bad else "RESULT FAIL")
sys.exit(1 if bad else 0)
