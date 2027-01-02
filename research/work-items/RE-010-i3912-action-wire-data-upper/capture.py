"""Place uncovered data through matched functions of compiled objects.

capture.py NAME PATH...   objects, archives or folders of one build -> $CAPS/NAME.json
capture.py --merge        $CAPS/*.json -> compiled.json: the objects that hold an address of wanted.json, the data they
                          point to, and up to two matched functions that name each of them
wanted.json lists the open addresses at or above 0x7dbb96 that action-wire code names, with every registered function
that has a RIP-relative displacement to them.
"""
import json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from engine import *

def _strict_object_pairs_266_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


H = Path(__file__).resolve().parent
CAPS = Path(os.environ.get('CAPS', H / 'caps'))


class Mem(Obj):
    def __init__(self, name, data):
        self._d = data
        Obj.__init__(self, name)


def ar(path):
    d = Path(path).read_bytes(); o = 8; names = b""
    while o + 60 <= len(d):
        n = d[o:o+16].decode("latin-1").strip(); size = int(d[o+48:o+58]); body = d[o+60:o+60+size]
        if n == "//": names = body
        elif n.startswith("/") and n[1:].isdigit(): n = names[int(n[1:]):].split(b"/\n")[0].decode()
        if body[:4] == b"\x7fELF": yield n.rstrip("/"), body
        o += 60 + size + (size & 1)


def objects(paths):
    for p in paths:
        p = Path(p)
        fs = sorted(q for q in p.rglob("*") if q.suffix in (".o", ".rlib", ".a")) if p.is_dir() else [p]
        for f in fs:
            if ".no-opt." in f.name or ".thin-lto-after" in f.name: continue
            b = f.read_bytes()
            if b[:4] == b"\x7fELF": yield f.name, b
            elif b[:8] == b"!<arch>\n": yield from ar(f)


def main(name, paths):
    CAPS.mkdir(exist_ok=True); node = Node(); users = json.load(open(H/"wanted.json"), object_pairs_hook=_strict_object_pairs_266_0034); want = sorted(int(t, 16) for t in users)
    todo = {}
    for t, us in users.items():
        for u in us: todo.setdefault(u[1], {}).setdefault(int(u[0], 16), []).append(int(t, 16))
    pool = Pool.__new__(Pool); pool.objs = []; pool.where = {}
    for n, b in objects(paths):
        o = Obj.__new__(Obj); tmp = CAPS/"tmp.o"; tmp.write_bytes(b)
        o.__init__(tmp); o.path = n
        pool.objs.append(o)
        for s, k in o.defs.items():
            if o.syms[k][2]: pool.where.setdefault(s, (o, k))
    (CAPS/"tmp.o").unlink(missing_ok=True)
    out, fails, nf, sizes, own = {}, {}, 0, {}, {}
    for o, k in pool.functions():
        s = o.syms[k]; nf += 1
        for va, ts in todo.get(s[5], {}).items():
            rows = masked_equal(o, k, node, va, s[5])
            sizes.setdefault(va, [0, set()]); sizes[va][0] += 1; sizes[va][1].add(s[0][:110])
            if rows is None: continue
            P = Placer(node); P.owner = {va: (id(o), s[3])}
            for p, kind, sym, add in rows:
                if kind != 2: continue
                symva = va + p + struct.unpack("<i", node.read(va + p, 4))[0] - add
                o2, k2 = pool.resolve(o, sym)
                if o2 is None:
                    if symva in want: fails.setdefault(symva, set()).add((va, "undefined " + o.syms[sym][0]))
                    continue
                s2 = o2.syms[k2]; sec = o2.secs[s2[3]]
                if sec[2] & 4: continue
                inner = min(max(0, s2[4] + add + 4), max(sec[5] - 1, 0)) if s2[1] == 3 else s2[4]
                begin, size, basis = P.extent(o2, s2[3], inner, 0)
                start = symva - s2[4] + begin
                hit = [t for t in want if start <= t < start + size]
                if not hit: continue
                P.fail = []; before = set(P.found)
                if P.place(pool, o2, s2[3], symva - s2[4], inner, va):
                    own[va] = dict(size=s[5], symbol=s[0], obj=o.path, raw=o.body(s[3])[s[4]:s[4]+s[5]].hex(),
                                   rows=[[p1, k1, a1, o.syms[y1][0] or o.secs[o.syms[y1][3]][0]] for p1, k1, y1, a1 in rows])
                    for a in set(P.found) - before | {start}:
                        r = P.found[a]
                        if a in out: out[a]["users"].append([va, p, kind, add, s[0], start - symva]) if a == start else None; continue
                        out[a] = dict(start=a, size=r["size"], raw=r["raw"].hex(), cells=r["cells"], symbols=r["symbols"], section=r["section"], input=r["input"], align=r["align"], basis=r["basis"],
                                      kinds=r["kinds"], relocs=r["relocs"], links=[[x[0], x[1], x[2]] for x in r["links"]], obj=r["obj"],
                                      users=[[va, p, kind, add, s[0], start - symva]] if a == start else [], via=sorted(map(str, r["users"])))
                else:
                    for t in hit: fails.setdefault(t, set()).add((va, str(P.fail[:2])[:300]))
    got = sorted(t for t in want if any(a <= t < a + r["size"] for a, r in out.items()))
    json.dump(dict(name=name, owners=own, objects=out), open(CAPS/f"{name}.json", "w"))
    prev = set()
    for f in CAPS.glob("*.json"):
        if f.stem != name:
            for r in json.load(open(f), object_pairs_hook=_strict_object_pairs_266_0034)["objects"].values(): prev |= {t for t in want if r["start"] <= t < r["start"] + r["size"]}
    new = [t for t in got if t not in prev]
    print(f"{name}: {len(pool.objs)} objects {nf} functions, matched windows with want {sorted(hex(v) for v in sizes if any(True for r in out.values() for u in r['users'] if u[0]==v))[:12]}")
    print(f"{name}: placed {len(got)} wanted, {len(new)} new: {[hex(t) for t in new][:40]}; total {len(prev | set(got))}/{len(want)}")
    for t, f in fails.items():
        if t not in got and t not in prev: print("  fail", hex(t), sorted(f)[:2])
    for va, (n, syms) in sizes.items():
        if not any(u[0] == va for r in out.values() for u in r["users"]):
            open_ = [t for t in todo_of(todo, va) if t not in got and t not in prev]
            if open_ and any("action" in x or "serde" in x for x in syms): print("  same size, not equal", hex(va), n, sorted(syms)[:2])


def todo_of(todo, va):
    return next((d[va] for d in todo.values() if va in d), [])


def merge():
    want=sorted(int(t,16) for t in json.load(open(H/'wanted.json'), object_pairs_hook=_strict_object_pairs_266_0034))
    objs,owners,builds={}, {}, set()
    node=Node()
    for f in sorted(CAPS.glob('*.json'),key=lambda f:(f.stem!='display',f.stem)):
        d=json.load(open(f), object_pairs_hook=_strict_object_pairs_266_0034)
        for r in d['objects'].values():
            r['build']=d['name']; o=objs.get(r['start'])
            slots={o1 for o1 in range(r['size']) if r['start']+o1 in node.rel}
            if slots!={s[0] for s in r['links']}:   # a vtable with other pointer slots belongs to another type
                print('dropped',d['name'],hex(r['start']),'pointer slots differ:',sorted(slots),sorted(s[0] for s in r['links'])); continue
            if o is None or (r['size']>o['size'] and r['users']): objs[r['start']]=r
            elif o and not o['users'] and r['users'] : objs[r['start']]=r
        for v,o in d['owners'].items(): owners.setdefault((d['name'],v),o)
    keep={a for a,r in objs.items() if any(a<=t<a+r['size'] for t in want)}
    todo=list(keep)
    while todo:
        r=objs[todo.pop()]
        for s in r['links']:
            if s[1]=='data':
                for a,q in objs.items():
                    if a<=s[2]<a+q['size'] and a not in keep: keep.add(a); todo.append(a)
    out,own=[],{}
    for a in sorted(keep):
        r=objs[a]; seen=[]; us=[]
        for u in r['users']:
            if u[0] not in seen and len(seen)<2: seen.append(u[0]); us.append(u)
        r['users']=us; r.pop('via',None)
        r.pop('kinds',None); r.pop('relocs',None); r['align']=max(r['align'],1); r.pop('hex',None)
        for u in us: own[str(u[0])]=owners[(r['build'],str(u[0]))]
        builds.add(r['build']); out.append(r)
    (H/'compiled.json').write_text(json.dumps(dict(owners=dict(sorted(own.items(),key=lambda x:int(x[0]))),objects=out),indent=0)+'\n')
    print(len(out),'objects',len(own),'owners',sorted(builds),'covers',sum(any(r['start']<=t<r['start']+r['size'] for r in out) for t in want),'/',len(want))


if __name__ == "__main__":
    merge() if sys.argv[1] == "--merge" else main(sys.argv[1], sys.argv[2:])
