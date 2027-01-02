"""Place uncovered data through matched functions of compiled objects.

capture.py NAME PATH...   objects, archives or folders of one build -> $CAPS/NAME.json
capture.py --merge        $CAPS/*.json -> unwind.json and compiled.json: the objects that hold an address of wanted.json, the data they
                          point to, and up to two matched functions that name each of them
wanted.json lists the open addresses that staking code names, with every registered function
that has a RIP-relative displacement to them.
"""
import json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from engine import *
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as U

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


FRAMES = {952: 0x241d410, 2469: 0x36c8a10, 4584: 0x36c93c0, 3409: 0x3c3c260, 2876: 0x4159450, 3480: 0x4224b30}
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
    CAPS.mkdir(exist_ok=True); node = Node(); users = json.load(open(H/"wanted.json"), object_pairs_hook=_strict_object_pairs_265_0004); want = sorted(int(t, 16) for t in users)
    todo = {}
    for t, us in users.items():
        for u in us: todo.setdefault(u[1], {}).setdefault(int(u[0], 16), []).append(int(t, 16))
    pool = Pool.__new__(Pool); pool.objs = []; pool.where = {}
    for n, b in objects(paths):
        o = Obj.__new__(Obj); tmp = CAPS/"tmp.o"; tmp.write_bytes(b)
        o.__init__(tmp); o.path = n; o._raw = b
        pool.objs.append(o)
        for s, k in o.defs.items():
            if o.syms[k][2]: pool.where.setdefault(s, (o, k))
    (CAPS/"tmp.o").unlink(missing_ok=True)
    out, fails, nf, sizes, own, sites, frames = {}, {}, 0, {}, {}, {}, {}
    for o, k in pool.functions():
        s = o.syms[k]; nf += 1
        va = FRAMES.get(s[5])
        if va and s[3] and va not in frames and masked_equal(o, k, node, va, s[5]) is not None:
            f = U.Object(o._raw).frame(s[3], s[4])
            frames[va] = dict(result=U.cause(f, U.load_target().frame(va)), symbol=s[0], obj=o.path, compiled={n: f[n].hex() if isinstance(f[n], bytes) else f[n] for n in U.FIELDS})
            print(f"{name}: unwind {va:#x} {frames[va]['result']}")
        for va, ts in todo.get(s[5], {}).items():
            rows = masked_equal(o, k, node, va, s[5])
            sizes.setdefault(va, [0, set()]); sizes[va][0] += 1; sizes[va][1].add(s[0][:110])
            if rows is None: continue
            P = Placer(node); P.owner = {va: (id(o), s[3])}
            for p, kind, sym, add in rows:
                if kind not in (2, 9, 41, 42): continue
                symva = va + p + struct.unpack("<i", node.read(va + p, 4))[0] - add
                if kind != 2:                               # through a GOT slot
                    symva = node.rel.get(symva, (0, 0))[1]
                    if symva not in want: continue
                o2, k2 = pool.resolve(o, sym)
                def site(start):                            # the reader names it, but this build has no equal object for it
                    own[va] = owner(o, s, rows)
                    sites.setdefault(start, []).append([va, p, kind, add, s[0], start - symva])
                if o2 is None:
                    if symva in want: fails.setdefault(symva, set()).add((va, "undefined " + o.syms[sym][0])); site(symva)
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
                    own[va] = owner(o, s, rows)
                    for a in set(P.found) - before | {start}:
                        r = P.found[a]
                        if a in out: out[a]["users"].append([va, p, kind, add, s[0], start - symva]) if a == start else None; continue
                        out[a] = dict(start=a, size=r["size"], raw=r["raw"].hex(), cells=r["cells"], symbols=r["symbols"], section=r["section"], input=r["input"], align=r["align"], basis=r["basis"],
                                      kinds=r["kinds"], relocs=r["relocs"], links=[[x[0], x[1], x[2]] for x in r["links"]], obj=r["obj"],
                                      users=[[va, p, kind, add, s[0], start - symva]] if a == start else [], via=sorted(map(str, r["users"])))
                else:
                    for t in hit: fails.setdefault(t, set()).add((va, str(P.fail[:2])[:300]))
                    if sec[0].startswith(".data"): site(start)
    got = sorted(t for t in want if any(a <= t < a + r["size"] for a, r in out.items()))
    json.dump(dict(name=name, owners=own, objects=out, sites=sites, frames=frames), open(CAPS/f"{name}.json", "w"))
    prev = set()
    for f in CAPS.glob("*.json"):
        if f.stem != name:
            for r in json.load(open(f), object_pairs_hook=_strict_object_pairs_265_0004)["objects"].values(): prev |= {t for t in want if r["start"] <= t < r["start"] + r["size"]}
    new = [t for t in got if t not in prev]
    print(f"{name}: {len(pool.objs)} objects {nf} functions, matched windows with want {sorted(hex(v) for v in sizes if any(True for r in out.values() for u in r['users'] if u[0]==v))[:12]}")
    print(f"{name}: placed {len(got)} wanted, {len(new)} new: {[hex(t) for t in new][:40]}; total {len(prev | set(got))}/{len(want)}")
    for t, f in fails.items():
        if t not in got and t not in prev: print("  fail", hex(t), sorted(f)[:2])
    for va, (n, syms) in sizes.items():
        if not any(u[0] == va for r in out.values() for u in r["users"]):
            open_ = [t for t in todo_of(todo, va) if t not in got and t not in prev]
            if open_ and os.environ.get("NEAR"): print("  same size, not equal", hex(va), n, sorted(syms)[:2])


def owner(o, s, rows):
    return dict(size=s[5], symbol=s[0], obj=o.path, raw=o.body(s[3])[s[4]:s[4]+s[5]].hex(),
                rows=[[p1, k1, a1, o.syms[y1][0] or o.secs[o.syms[y1][3]][0]] for p1, k1, y1, a1 in rows])


def todo_of(todo, va):
    return next((d[va] for d in todo.values() if va in d), [])


def merge():
    want=sorted(int(t,16) for t in json.load(open(H/'wanted.json'), object_pairs_hook=_strict_object_pairs_265_0004))
    objs,owners,builds={}, {}, set()
    for f in sorted(CAPS.glob('*.json'),key=lambda f:f.stem):
        d=json.load(open(f), object_pairs_hook=_strict_object_pairs_265_0004)
        for r in d['objects'].values():
            r['build']=d['name']; o=objs.get(r['start'])
            if o is None or (r['size']>o['size'] and r['users']): objs[r['start']]=r
            elif o and not o['users'] and r['users'] : objs[r['start']]=r
        for v,o in d['owners'].items(): owners.setdefault((d['name'],v),o)
    node=Node(); open_={}
    for f in sorted(CAPS.glob('*.json')):
        d=json.load(open(f), object_pairs_hook=_strict_object_pairs_265_0004)
        for a,us in d.get('sites',{}).items(): open_.setdefault(int(a),[]).extend([d['name'],u] for u in us)
    o=Obj(CAPS/'sites.o'); pool=Pool.__new__(Pool); pool.objs=[o]; pool.where={n:(o,k) for n,k in o.defs.items()}
    for a,us in sorted(open_.items()):               # Locations and LazyLock statics that the reader's own build cannot have
        if any(r['start']<=a<r['start']+r['size'] for r in objs.values()): continue
        for i,sec in enumerate(o.secs):
            if sec[1]!=1 or not sec[2]&1 or not sec[5]: continue
            P=Placer(node); P.owner={}
            if not P.place(pool,o,i,a,0,us[0][1][0]): continue
            for q,r in P.found.items():
                new=dict(start=q,size=r['size'],raw=r['raw'].hex(),cells=r['cells'],symbols=r['symbols'],section=r['section'],input=r['input'],align=r['align'],basis=r['basis'],
                         kinds=r['kinds'],relocs=r['relocs'],links=[x[:3] for x in r['links']],obj='sites.o',build='sites',users=[u for _,u in us] if q==a else [])
                if q==a: new['reader_builds']={str(u[0]):b for b,u in us}
                if q==a or q not in objs: objs[q]=new
            break
        else: print('no compiled object for site',hex(a))
    #                                                  a vtable with other pointer slots belongs to another type
    for a in sorted(objs):
        slots={o for o in range(objs[a]['size']) if a+o in node.rel}
        if slots!={s[0] for s in objs[a]['links']}: print('dropped',hex(a),'pointer slots differ:',sorted(slots),sorted(s[0] for s in objs[a]['links'])); del objs[a]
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
        rb=r.pop('reader_builds',{})
        for u in us: own[str(u[0])]=owners[(rb.get(str(u[0]),r['build']),str(u[0]))]
        builds.add(r['build']); out.append(r)
    (H/'compiled.json').write_text(json.dumps(dict(owners=dict(sorted(own.items(),key=lambda x:int(x[0]))),objects=out),indent=0)+'\n')
    frames={}
    for f in sorted(CAPS.glob('*.json')):
        d=json.load(open(f), object_pairs_hook=_strict_object_pairs_265_0004)
        for v,x in d.get('frames',{}).items(): frames.setdefault(int(v),dict(start=int(v),build=d['name'],**x))
    (H/'unwind.json').write_text(json.dumps([frames[v] for v in sorted(frames)],indent=1)+'\n')
    print(len(out),'objects',len(own),'owners',sorted(builds),'covers',sum(any(r['start']<=t<r['start']+r['size'] for r in out) for t in want),'/',len(want))


if __name__ == "__main__":
    merge() if sys.argv[1] == "--merge" else main(sys.argv[1], sys.argv[2:])
