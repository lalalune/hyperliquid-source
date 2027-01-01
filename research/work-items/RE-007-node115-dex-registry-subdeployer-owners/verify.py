#!/usr/bin/env python3
"""Owners of the outcome sub-deployer serializers registered under dex-registry (node #115, issue #3920).

Static reads of the ELF only (sections, R_X86_64_RELATIVE relocations, capstone).  No execution.
Rows: registered first-party dex-registry windows labelled Fam33 or SubDeployerAllow.
  E. enum writers: the set of (lea string, mov length) names in the body equals a VARIANTS slice in
     .data.rel.ro; the type name is the string loaded next to that slice (helpers copied from
     RE-007-node115-dex-registry-outcome-owners/verify.py); the owner is that type's RE-001 type-owners.tsv owner.
  S. struct writers: every other registered window with the same length and the same instructions
     (branch, call and rip-relative displacements masked) is first-party and belongs to one component,
     and the body's calls reach an E row of this packet.  The owner is that component and the label
     follows those twins.
  G. otherwise, walk up at most four levels of direct callers (rel32 call/jmp, FDE extents from tools/fde_extents.py);
     the first level that reaches registered first-party windows decides when every caller at that level is such a
     window and all belong to one component.
Run: python3 verify.py [--write | --apply]
"""
import bisect, collections, json, re, struct, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
TYPES = ROOT / "research/work-items/RE-001-node115-function-owners/type-owners.tsv"
LABEL = re.compile(r"Fam33|SubDeployerAllow")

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
for line in TYPES.read_text().splitlines()[1:]:
    f = line.split("\t")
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
from moved import restore  # noqa: E402  owners before recorded moves, so moved rows stay selected

REG, W = [], []
for fn in sorted((ROOT / "research/byte-windows").glob("*.json")):
    ws = json.loads(fn.read_text()).get("windows", [])
    for w in ws:
        if w.get("target") == "node115":
            REG.append((fn.name, w))
    for w in restore(ws):
        if w.get("target") == "node115" and w.get("component") == "dex-registry" and not w.get("dependency") \
                and LABEL.search(w["label"]):
            W.append((fn.name, w))
W.sort(key=lambda t: t[1]["start"])
MASK = re.compile(r"0x[0-9a-f]+")


def sig(s, e):
    out = []
    for i in CS.disasm(TB[s - T0:e - T0], s):
        op = i.op_str
        if i.mnemonic.startswith("j") or i.mnemonic == "call" or "rip" in op:
            op = MASK.sub("X", op)
        out.append(i.mnemonic + " " + op)
    return tuple(out)


def calls(s, e):
    return {int(i.op_str, 16) for i in CS.disasm(TB[s - T0:e - T0], s)
            if i.mnemonic in ("call", "jmp") and re.fullmatch(r"0x[0-9a-f]+", i.op_str)}


def names(s, e):
    out = []
    for a, x, n in leas(s, e):
        if R0 <= x < R0 + len(RB) and n and 0 < n < 64:
            b = RB[x - R0:x - R0 + n]
            if re.fullmatch(rb"[a-z][A-Za-z0-9]*", b):
                out.append(b.decode())
    return out


def arms(s, e):
    """Entries of the one rodata jump table indexed inside the body (lea table; movsxd), counted while targets stay in the body."""
    ins = list(CS.disasm(TB[s - T0:e - T0], s))
    out = set()
    for k, i in enumerate(ins):
        m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", i.op_str)
        if i.mnemonic == "lea" and m and any(j.mnemonic == "movsxd" for j in ins[k + 1:k + 4]):
            x = i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            if not R0 <= x < R0 + len(RB):
                continue
            c = 0
            while s <= x + struct.unpack_from("<i", RB, x - R0 + 4 * c)[0] < e:
                c += 1
            out.add(c)
    return out.pop() if len(out) == 1 else None


bysig = collections.defaultdict(list)
for shard, w in REG:
    bysig[(w["end"] - w["start"])].append((shard, w))

rows = []
for shard, w in W:
    s, e = w["start"], w["end"]
    nm = sorted(set(names(s, e)))
    r = {"id": w["id"], "shard": shard, "start": s, "end": e, "label": w["label"], "names": nm,
         "method": None, "evidence": "", "type": [], "owner": None, "decision": "unresolved"}
    fits = [x for x in refs if pair(x) in nm and (slice_at(x, len(nm)) or [None])[0] == pair(x)
            and set(slice_at(x, len(nm))) == set(nm)] if len(nm) >= 2 else []
    cand = collections.Counter()
    for x in fits:
        cand += names_for(x, len(nm))
    tn = sorted({t for t, _ in cand})
    how = "E"
    if not (len(tn) == 1 and TY[tn[0]][1] == "reviewed") and len(nm) >= 2:
        fits, cand = [], collections.Counter()
        for x in refs:
            for n in range(len(nm) + 1, 17):
                sl = slice_at(x, n)
                if not sl:
                    break
                if set(nm) <= set(sl) and n == arms(s, e):
                    got = names_for(x, n)
                    if got:
                        fits.append(x)
                        cand += got
        tn = sorted({t for t, _ in cand})
        how = "E2"
        if tn:
            r["arms"] = arms(s, e)
    if len(tn) == 1 and TY[tn[0]][0].startswith("component:") and TY[tn[0]][1] == "reviewed":
        r.update(method=how, type=tn, owner=TY[tn[0]][0].split(":", 1)[1],
                 evidence="VARIANTS %s %s [%s] -> %s (%s)" % (",".join("%#x" % x for x in fits), "x%d" % len(nm) if how == "E" else "names in a %d-entry slice, %d-arm jump table" % (arms(s, e), arms(s, e)), ", ".join(nm), tn[0], TY[tn[0]][1]))
    rows.append(r)
E = {r["start"]: r for r in rows if r["method"] in ("E", "E2")}
for r in rows:
    if r["method"]:
        continue
    s, e = r["start"], r["end"]
    me = sig(s, e)
    twins = [(sh, w) for sh, w in bysig[e - s] if w["start"] != s and sig(w["start"], w["end"]) == me]
    comps = {(w["component"], w.get("dependency", "")) for _, w in twins}
    enum = sorted(E[c]["type"][0] for c in calls(s, e) if c in E)
    r["twins"] = ["%#x:%s" % (w["start"], w["component"]) for _, w in twins]
    r["enum_callees"] = enum
    if twins and len(comps) == 1 and not next(iter(comps))[1] and enum:
        owner = next(iter(comps))[0]
        r.update(method="S", owner=owner, type=enum,
                 evidence="twins %s; enum callee %s; keys [%s]" % (", ".join(r["twins"]), ", ".join(enum), ", ".join(r["names"])))
        r["twin_label"] = twins[0][1]["label"]
left = [r for r in rows if not r["method"]]
if left:
    import numpy as np
    sys.path.insert(0, str(ROOT / "tools"))
    import fde_extents  # noqa: E402
    _, fdes, _ = fde_extents.fde_extents(NODE.read_bytes())
    FX = sorted((f["start"], f["end"]) for f in fdes if f["section"] == ".text")
    FS = np.array([a for a, _ in FX], dtype=np.int64)
    FE = np.array([b for _, b in FX], dtype=np.int64)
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
    for c, x in zip(FS[k[inside]].tolist(), tgt[inside].tolist()):
        graph[x].add(c)
    fp = {w["start"]: w for _, w in REG if not w.get("dependency")}
    for r in left:
        seen, level, path = {r["start"]}, {r["start"]}, []
        for depth in range(1, 5):
            nxt = {c for x in level for c in graph[x]} - seen
            seen |= nxt
            hit = sorted(c for c in nxt if c in fp)
            path.append(len(nxt))
            if hit:
                comps = {fp[c]["component"] for c in hit}
                r["walk"] = ["%#x:%s" % (c, fp[c]["component"]) for c in hit]
                if len(comps) == 1 and nxt == set(hit):
                    r.update(method="G", owner=comps.pop(),
                             evidence="caller walk: level %d reaches %s through %s non-first-party caller(s)" % (
                                 depth, ", ".join(r["walk"]), "+".join(str(n) for n in path[:-1]) or "0"))
                    if r["names"] == ["allowed", "user", "variant"]:
                        r["twin_label"] = "outcome SetSubDeployerInput JSON serialize, keys variant user allowed"
                break
            level = nxt
            if not level:
                break
for r in rows:
    if r["owner"]:
        r["decision"] = "move" if r["owner"] != "dex-registry" else "keep"
    print("%s %-30s %-6s %-12s %s" % (hex(r["start"]), r["id"][:30], r["method"], r["owner"], r["evidence"][:150]))
summ = collections.Counter()
cnt = collections.Counter()
for r in rows:
    summ[(r["decision"], r["owner"])] += r["end"] - r["start"]
    cnt[(r["decision"], r["owner"])] += 1
for k in sorted(summ, key=str):
    print("SUMMARY %-10s %-12s windows %3d bytes %6d" % (k[0], k[1], cnt[k], summ[k]))


def new_label(r):
    a = "(%#x)" % r["start"]
    if r["method"] in ("E", "E2"):
        return "%s %s enum serialize %s" % (r["owner"], r["type"][0], a)
    if "twin_label" not in r:
        return "%s %s %s" % (r["owner"], re.sub(r"^dex-registry ", "", re.sub(r"\s*\(0x[0-9a-f]+\)", "", r["label"])), a)
    base = re.sub(r"\s*\(0x[0-9a-f]+\)", "", r["twin_label"])
    return "%s %s %s" % (r["owner"], base, a)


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
        fn.write_text(json.dumps(d, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + ("\n" if raw.endswith("\n") else ""))
    sys.exit(0)
doc = {"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "rows": rows}
path = HERE / "decisions.json"
if "--write" in sys.argv:
    path.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print("wrote decisions.json")
    sys.exit(0)
pinned = {r["id"]: (r["type"], r["owner"]) for r in json.loads(path.read_text())["rows"]}
live = {r["id"]: (r["type"], r["owner"]) for r in rows}
bad = [i for i in pinned if i in live and live[i] != pinned[i]]
for i in bad:
    print("CHANGED", i, pinned[i], "->", live[i])
gone = sorted(set(pinned) - set(live))
moved = {i for i, (t, o) in pinned.items() if o and o != "dex-registry"}
now = {w["id"]: w["component"] for _, w in REG if w["id"] in moved}
for i in sorted(moved):
    if now.get(i) != pinned[i][1]:
        bad.append(i)
        print("NOT MOVED", i, now.get(i), "want", pinned[i][1])
print("moved windows registered under the decided owner: %d of %d" % (sum(now.get(i) == pinned[i][1] for i in moved), len(moved)))
print("pinned %d, live %d, changed %d, no longer selected %d" % (len(pinned), len(live), len(bad), len(gone)))
print("RESULT PASS" if not bad else "RESULT FAIL")
sys.exit(1 if bad else 0)
