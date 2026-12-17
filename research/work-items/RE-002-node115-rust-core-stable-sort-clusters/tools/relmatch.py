"""Match compiled functions from objects, rlibs or build dirs against uncompared node 115 FDEs and resolve
every relocation of each hit against node memory. Run from a checkout.
relmatch.py [--part X.tsv] [--min N] [--all] [--lib PATH] [--json OUT] [--show N] PATH...
--lib adds objects used only to resolve callees. Per relocation: equal (callee body equal outside its own
relocations, data equal, or import name equal), differs (contradicted), unverified (no source body or FDE)."""
import argparse, bisect, collections, json, re, sys
from relobj import members, strip, demangle
from relnode import ROOT, Node, Linker
from byte_progress import load_registry

CRATE = re.compile(r"Cs[0-9A-Za-z]+_")


def resolve_any(lk, named, ob, s, d, slot, addend):
    """Resolve a field; a function that differs in this codegen-unit layout may be the same monomorphization
    compiled in another layout of the same probe source. The detail text then says so."""
    oc, dt = lk.resolve(ob, s, d, slot, 0, addend)
    if oc == "differs" and dt.startswith("callee "):
        for o2, s2 in named.get(CRATE.sub("", ob.sym[s][0]), ()):
            if o2 is not ob:
                oc2, dt2 = lk.resolve(o2, s2, d, slot, 0, addend)
                if oc2 == "equal":
                    return oc2, dt2 + " [body from another codegen-unit layout]"
    return oc, dt


def run(paths, part=None, minb=1, every=False, libs=(), log=print, own=None):
    node = Node(); objs = [o for p in paths for o in members(p)]
    lk = Linker(node, objs + [o for p in libs for o in members(p)])
    named = collections.defaultdict(list)
    for o in objs:
        for k, nm, *_ in o.funcs(): named[CRATE.sub("", nm)].append((o, k))
    iv = sorted((w["start"], w["end"]) for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and not (own and w["id"].startswith(own)))
    st = [x[0] for x in iv]
    def free(a, b):
        i = bisect.bisect_right(st, a)
        return not ((i and iv[i - 1][1] > a) or (i < len(iv) and iv[i][0] < b))
    only = {int(l.split("\t")[0], 16) for l in open(part) if l[:2] == "0x"} if part else None
    bl = collections.defaultdict(list)
    for a, b in node.fde.items():
        if b - a >= minb and (only is None or a in only) and (every or free(a, b)): bl[b - a].append(a)
    hits = collections.defaultdict(list); seen = set(); nf = 0
    for ob in objs:
        for k, nm, body, rels in ob.funcs():
            if "_rjem_" in nm or "jem_abi" in nm or "probe_lib" in nm or "probe_bin" in nm: continue
            nf += 1
            if len(body) not in bl: continue
            m = bytearray(body)
            for o, *_ in rels: m[o:o + 4] = b"\0" * 4
            key = (strip(nm), bytes(m), tuple((o, t, ob.sym[s][0] or (ob.name, s), a) for o, t, s, a in rels))
            if key in seen: continue
            seen.add(key)
            for va in bl[len(body)]:
                rows, why = lk.fields(body, rels, va)
                if rows is None: continue
                res = []
                for r, s, d, slot in rows:
                    oc, dt = resolve_any(lk, named, ob, s, d, slot, r["addend"])
                    res.append({"offset": r["offset"], "outcome": oc, "detail": dt, "symbol": strip(ob.sym[s][0]), "field_target": d})
                c = collections.Counter(x["outcome"] for x in res)
                hits[va].append({"start": va, "end": va + len(body), "object": ob.name, "symbol": strip(nm),
                    "demangled": demangle(nm), "body": body.hex(), "equal": c["equal"], "differs": c["differs"],
                    "unverified": c["unverified"], "relocations": [r for r, *_ in rows], "resolution": res})
    best = {va: sorted(h, key=lambda x: (x["differs"], x["unverified"], x["demangled"])) for va, h in hits.items()}
    tot = lambda f: (sum(1 for h in best.values() if f(h[0])), sum(h[0]["end"] - h[0]["start"] for h in best.values() if f(h[0])))
    log(f"objects {len(objs)} functions {nf}; free FDEs {sum(map(len, bl.values()))}; hits %d / %d B" % tot(lambda h: True),
        "; no contradicted reference %d / %d B" % tot(lambda h: not h["differs"]),
        "; every reference equal %d / %d B" % tot(lambda h: not h["differs"] and not h["unverified"]))
    return best

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__); ap.add_argument("--part"); ap.add_argument("--min", type=int, default=1)
    ap.add_argument("--all", action="store_true"); ap.add_argument("--json"); ap.add_argument("--show", type=int, default=40)
    ap.add_argument("--lib", action="append", default=[]); ap.add_argument("paths", nargs="+"); a = ap.parse_args()
    best = run(a.paths, a.part, a.min, a.all, a.lib)
    for va, h in sorted(best.items(), key=lambda x: x[0] - x[1][0]["end"])[:a.show]:
        x = h[0]; names = len({y["demangled"] for y in h if not y["differs"]})
        print(f"{va:#x} {x['end']-va:5d} eq={x['equal']} diff={x['differs']} consistent_names={names} {x['demangled'][:120]}")
        for r in [r for r in x["resolution"] if r["outcome"] == "differs"][:2]: print("      differs:", r["detail"][:170])
    if a.json: json.dump({hex(k): v for k, v in sorted(best.items())}, open(a.json, "w"), indent=1)
