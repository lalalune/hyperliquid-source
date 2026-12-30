"""Compare HTTP stack Locations emitted in a linked PIE and the callers that take their addresses."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import bisect
import lzma
import numpy as np
import struct
import sys

import capstone

sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sys.argv[3:] in ([], ["--register"])
base = Path("research/work-items")
t = u.load_target()
directory = Path(sys.argv[1])
q = u.Image((directory/"base").read_bytes())
print("node115", u.SHA256, "probe", sha256(q.data).hexdigest())


def raw(e, sec, va, n):
    j = e._offset(sec, va)
    assert e._offset(sec, va+n-1) == j+n-1
    return e.data[j:j+n]


def relas(e, name):
    sec = e.secs[name]
    items = {}
    for p, info, a in struct.iter_unpack("<QQq", raw(e, name, sec["address"], sec["size"])):
        assert p not in items
        items[p] = (info & 0xffffffff, info >> 32, a)
    return items


def dest(e, f, k):
    return f+k+4+struct.unpack("<i", raw(e, ".text", f+k, 4))[0]


def within(rel, f, n):
    return {k: rel[f+k] for k in range(n) if f+k in rel}


symbols = {e: list(e._symtab(".symtab", ".strtab")) for e in (q,)}
dyn = {e: relas(e, ".rela.dyn") for e in (q,t)}
statics = {e: relas(e, ".rela.data.rel.ro") for e in (q,)}
texts = {e: relas(e, ".rela.text") for e in (q,)}
text = texts[q]
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def locations(e):
    rr, ro = e.secs[".data.rel.ro"], e.secs[".rodata"]
    result = {}
    for p, (kind, idx, a) in dyn[e].items():
        if (kind, idx) != (8, 0) or not rr["address"] <= p <= rr["address"]+rr["size"]-24:
            continue
        ptr, n, line, col = struct.unpack("<QQII", raw(e, ".data.rel.ro", p, 24))
        if not (0 < n < 400 and 0 < line < 100000 and 0 < col < 5000):
            continue
        if not ro["address"] <= a <= ro["address"]+ro["size"]-n:
            continue
        path = raw(e, ".rodata", a, n)
        if not path.endswith(b".rs") or not path.startswith(tuple(b"/home/ubuntu/hl/code_Mainnet/z_vendor/"+x+b"/src/" for x in (b"h2",b"hyper",b"tokio",b"bytes",b"http-0.2.12"))):
            continue
        assert ptr == p % 8 == 0 and set(within(dyn[e], p-7, 31)) == {7}
        if e is not t:
            assert set(within(statics[e], p-7, 31)) == {7}
            typ, i, add = statics[e][p]
            assert typ == 1 and symbols[e][i][2]+add == a
        result[p] = path.decode(), line, col
    return result


def xrefs(e, wanted):
    starts = sorted(e.fdes)
    sec = e.secs[".text"]
    low, high = min(wanted), max(wanted)
    cand = defaultdict(dict)
    # A candidate is only a signed displacement until the FDE decodes to a LEA.
    for off in range(0, sec["size"]-3, 1 << 20):
        n = min(1 << 20, sec["size"]-3-off)
        va = sec["address"]+off
        d = np.ndarray((n,), "<i4", e.data, sec["offset"]+off, (1,))
        points = d+np.arange(va+4, va+4+n)
        for j in np.flatnonzero((points >= low) & (points <= high)):
            a = int(points[j])
            if a in wanted:
                p = va+int(j)
                f = starts[bisect.bisect_right(starts, p)-1]
                cand[f][p+4] = a
    refs = defaultdict(list)
    for f, items in sorted(cand.items()):
        code = e.body(f, e.fdes[f]["end"]-f)
        for ip, n, op, args in cs.disasm_lite(code, f):
            if ip+n in items and op == "lea" and "[rip " in args and n == 7:
                ins, = cs.disasm(code[ip-f:ip-f+n], ip)
                assert ins.disp_size == 4 and ins.disp_offset == 3
                a = items[ip+n]
                assert a == ip+n+ins.disp
                if e is not t:
                    typ, i, add = texts[e][ip+3]
                    assert typ == 2 and symbols[e][i][2]+add+4 == a
                refs[a].append((f, ip))
    return refs


src, tgt = locations(q), locations(t)
by_key = defaultdict(list)
for a, key in sorted(src.items()):
    by_key[key].append(a)
records = {b: key for b, key in sorted(tgt.items()) if key in by_key}
print("matching", len(set(records.values())), len(records))
qr = xrefs(q, {a for key in records.values() for a in by_key[key]})
tr = xrefs(t, tgt)
for refs in (qr, tr):
    print("loads", len(refs), sum(map(len, refs.values())), len({f for uses in refs.values() for f, ip in uses}))
audit = base/"RE-002-node115-data-objects/objects.tsv.xz"
assert sha256(audit.read_bytes()).hexdigest() == "c54a35311bb02f2216852af463835d4f17c5f443daac8d6954b18e4aa8e0ef8b"
prior = {}
with lzma.open(audit, "rt") as lines:
    for row in lines:
        va, size, kind, compared, owner = row.split("\t")
        prior[int(va, 16)] = int(size), kind, int(compared)
print("prior", Counter(prior.get(b) for b in records))
print("no LEA", [hex(b) for b in records if b not in tr][:12])
print("no src", [hex(b) for b,key in records.items() if not any(a in qr for a in by_key[key])][:12])
print("miss", len(tgt)-len(records))
anchors = {}
matches = defaultdict(set)
for b, key in records.items():
    for a in by_key[key]:
        for src_f, s_ip in qr[a]:
            n = q.fdes[src_f]["end"]-src_f
            for f, ip in tr[b]:
                if t.fdes[f]["end"]-f != n or s_ip-src_f != ip-f:
                    continue
                x, y = q.body(src_f, n), t.body(f, n)
                fields = within(text, src_f, n)
                if not u.same_code(x, [(k,4) for k in fields], y):
                    continue
                anchors[src_f, f] = (n, sum(i==j for i,j in zip(x,y)), fields)
                matches[b].add((a, src_f, f, ip-f))
print("before deduplication: caller pairs", len(anchors), len(matches), len(set(f for s,f in anchors)), Counter(k for n,eq,fields in anchors.values() for k,i,a in fields.values()))
print("before deduplication: sizes", sum(n for n,eq,fields in anchors.values()), sum(eq for n,eq,fields in anchors.values()), sum(len(fields) for n,eq,fields in anchors.values()))
rejected = set()
for s,f in anchors:
    for k,(typ,_,_) in anchors[s,f][2].items():
        if typ != 2:
            continue
        a,b = dest(q,s,k),dest(t,f,k)
        if src.get(a) != tgt.get(b):
            print("exclude",hex(s),hex(f),k,hex(a),hex(b))
            rejected.add((s,f))
            break
chosen = {}
for s, f in sorted(anchors):
    if (s,f) not in rejected:
        chosen.setdefault(f, s)
counts = Counter()
for f, s in sorted(chosen.items()):
    n, equal, fields = anchors[s, f]
    x, y = q.body(s, n), t.body(f, n)
    masks = [(k, 4) for k in fields]
    assert all(typ in {2, 4, 9, 22, 23} for typ, i, add in fields.values())
    assert all(0 < k <= n-4 for k in fields)
    assert all(k+4 <= j for k,j in zip(fields,list(fields)[1:]))
    assert not u.same_code(x, masks, y[:-1])
    assert not u.same_code(x, masks, bytes([y[0]^1])+y[1:])
    operands = set()
    for ins in cs.disasm(y, f):
        # With a 66 prefix Capstone can report disp_size 2 for a disp32.
        if ins.disp_size == 4 or (ins.disp_offset and ins.disp_offset + 4 == ins.size):
            operands.add(ins.address-f+ins.disp_offset)
        if ins.imm_size == 4:
            operands.add(ins.address-f+ins.imm_offset)
    assert set(fields) <= operands
    why = u.cause(q.frame(s), t.frame(f))
    counts.update({"bytes":n, "raw":equal, "fields":len(fields), why:1})
    print("F",hex(s),hex(f),hex(f+n),hex(t.fdes[f]["fde"]),why,equal,
          sha256(x).hexdigest(),sha256(y).hexdigest(),
          ",".join(f"{k}/{r}" for k,(r,i,add) in fields.items()),q.names.get(s))
print("distinct callers", counts)
print("with selected pairs",sum(any(chosen.get(f) == s for a,s,f,k in edges) for edges in matches.values()))

assert len(tgt) == len(tr) == 2011 and len(records) == 1900
assert sum(map(len,tr.values())) == 5967
assert all(tr[b] and any(qr[a] for a in by_key[key]) for b,key in records.items())
for b,key in sorted(tgt.items()):
    if b not in records:
        print("opt3 miss",hex(b),*key)
for name in sorted(set(x[0].split("/")[6] for x in tgt.values())):
    group = [b for b,key in tgt.items() if key[0].split("/")[6] == name]
    paired = [b for b in group if any(chosen.get(f) == s for a,s,f,k in matches[b])]
    print(name,len(group),sum(b in records for b in group),len(paired),
          sum(b in records and prior[b][2]==0 for b in group))
print("rejected",len(rejected),"selected",len(chosen))
print("unpaired",len({f for refs in tr.values() for f,_ in refs}-chosen.keys()))

def section(e,p):
    for name in (".data", ".got", ".rodata", ".data.rel.ro", ".text", ".plt", ".bss"):
        r = e.secs[name]
        if r["address"] <= p < r["address"]+r["size"]:
            return name
    raise AssertionError(hex(p))


groups = Counter()
got = defaultdict(list)
sites = defaultdict(list)
for f,s in sorted(chosen.items()):
    for k,(typ,i,add) in anchors[s,f][2].items():
        if typ in (22,23):
            groups[typ,"TLS"] += 1
            continue
        a,b = dest(q,s,k),dest(t,f,k)
        sec = section(q,a)
        assert sec == section(t,b)
        groups[typ,sec] += 1
        if sec == ".got":
            assert typ == 9 and add == -4
            got[a,b,i].append((f,k))
        if sec == ".data":
            assert typ == 2
            sites[a,b].append((f,k))
print("fields",groups)
imports = {e:list(e._symtab(".dynsym",".dynstr")) for e in (q,t)}
helpers = {}
objects = Counter()
for (a,b,i),uses in sorted(got.items()):
    name,ty,value = symbols[q][i]
    assert raw(q,".got",a,8) == raw(t,".got",b,8) == bytes(8)
    assert dyn[q][a][0] == dyn[t][b][0]
    summary = ",".join(f"{hex(f)}+{off}" for f,off in uses)
    if dyn[q][a][0] == 6:
        assert dyn[q][a][2] == dyn[t][b][2] == 0
        assert imports[q][dyn[q][a][1]][0] == name == imports[t][dyn[t][b][1]][0]
        objects["import"] += 1
        print("import",hex(a),hex(b),name,summary)
        continue
    assert dyn[q][a][:2] == dyn[t][b][:2] == (8,0)
    s,f = dyn[q][a][2],dyn[t][b][2]
    assert value == s and section(q,s) == section(t,f)
    objects[section(t,f)] += 1
    print("G",hex(a),hex(b),hex(s),hex(f),name,summary)
    if ty != 2 or (s,f) in helpers:
        continue
    if s not in q.fdes or f not in t.fdes:
        print("no FDE",hex(s),hex(f))
        helpers[s,f] = False
        continue
    n,h = q.fdes[s]["end"]-s,t.fdes[f]["end"]-f
    x,y = q.body(s,n),t.body(f,h)
    fields = within(text,s,n)
    masks = [(k,4) for k in fields]
    assert all(typ in {2,4,9,22,23,41,42} and 0<k<=n-4 for k,(typ,_,_) in fields.items())
    assert all(a+4 <= b for a,b in zip(fields,list(fields)[1:]))
    ok = u.same_code(x,masks,y)
    helpers[s,f] = ok
    if ok:
        assert not u.same_code(x,masks,y[:-1])
        assert not u.same_code(x,masks,bytes([y[0]^1])+y[1:])
    print("H",hex(s),hex(f),n,h,ok,u.cause(q.frame(s),t.frame(f)),
          sum(a==b for a,b in zip(x,y)) if n==h else "range",
          sha256(x).hexdigest(),sha256(y).hexdigest(),
          ",".join(f"{k}/{r}" for k,(r,i,add) in fields.items()) or "-")
print("GOT",len(got),len({b for a,b,i in got}),objects,len(helpers),sum(helpers.values()))
print("overlap",len({f for s,f in helpers}&chosen.keys()))

# Classify each direct .data reference and each GOT load of a .data address.
assert {k: counts[k] for k in ("bytes", "fields", "equal", "padding",)} == dict(bytes=517789, fields=15086, equal=746, padding=6)
assert len(chosen) == 752 and len(rejected) == 11
assert len(helpers) == 182 and sum(helpers.values()) == 165
assert len({b for a,b,i in got}) == 279
direct = set()
indirect = set()
for (a,b),uses in sorted(sites.items()):
    print("D",hex(a),hex(b),",".join(f"{hex(f)}+{k}" for f,k in uses))
    if 0x64fee18 <= b < 0x64fee40:
        continue
    k = 0 if b in dyn[t] else 16
    direct.add((a-k,b-k))
for a,b,i in got:
    if dyn[t][b][0] == 8 and section(t,dyn[t][b][2]) == ".data":
        if "MAX_LEVEL" in symbols[q][i][0]:
            continue
        assert "CALLSITE" in symbols[q][i][0]
        indirect.add((dyn[q][a][2],dyn[t][b][2]))
print("direct",len(direct),"GOT",len(indirect),"shared",len(direct&indirect))
ds = relas(q,".rela.data")


def pair(e,c):
    def read(sec,a,n,offsets):
        x = raw(e,sec,a,n)
        assert set(within(dyn[e],a-7,n+7)) == {j+7 for j in offsets}
        for j in offsets:
            assert dyn[e][a+j][:2] == (8,0) and x[j:j+8] == bytes(8)
            if e is q:
                r,i,add = (ds if sec == ".data" else statics[q])[a+j]
                assert r == 1 and symbols[q][i][2]+add == dyn[q][a+j][2]
        return x

    def ptr(a):
        return dyn[e][a][2]

    def string(a):
        n, = struct.unpack("<Q",raw(e,".data.rel.ro",a+8,8))
        return raw(e,".rodata",ptr(a),n)

    assert read(".data",c,24,[0]) == bytes(16)+b"\xff"+bytes(7)
    m = ptr(c)
    assert ptr(m+64) == c
    n, = struct.unpack("<Q",raw(e,".data.rel.ro",m+56,8))
    assert n < 256
    x = read(".data.rel.ro",m,120,[16,32,64,72,80,96]+([48] if n else []))
    fields = ()
    if n:
        start = ptr(m+48)
        read(".data.rel.ro",start,16*n,range(0,n*16,16))
        fields = tuple(string(start+j*16) for j in range(n))
    table = ptr(m+72)
    y = read(".data.rel.ro",table,48,[24,32,40])
    methods = tuple(ptr(table+j) for j in (24,32,40))
    return (x,y,tuple(string(m+j) for j in (16,32,80,96)),fields),m,table,methods


tables = set()
cycles = set()
for a,b in sorted(direct|indirect):
    x,s,p,left = pair(q,a)
    y,f,v,right = pair(t,b)
    print("cycle",hex(a),hex(b),hex(s),hex(f),hex(p),hex(v),x==y,y[2][3],struct.unpack_from("<I",y[0],12)[0])
    if x != y:
        print("disagreement",x[2:],y[2:])
        continue
    tables.add((p,v,left,right))
    cycles.add((a,b))
print("pairs",len(cycles),len({b for a,b in cycles}),len(tables))
for p,v,left,right in sorted(tables):
    print("table",hex(p),hex(v),list(map(hex,left)),list(map(hex,right)))
assert len(direct)==167 and len(indirect)==74 and len(cycles)==len({b for a,b in cycles})==241
assert len({v for p,v,left,right in tables}) == 21
core_panic, = (s for (s,f),ok in helpers.items() if f == 0x5c75b60 and not ok)
std_panic, = (s for (s,f),ok in helpers.items() if f == 0x5c75b60 and ok)
assert dyn[t][0x64e0d10] == (8,0,0x5c75b60)
for p,v,left,right in sorted(tables):
    for j,(a,b) in enumerate(zip(left,right,strict=True)):
        n = (24,4,14)[j]
        assert q.fdes[a]["end"] == a+n and t.fdes[b]["end"] == b+n
        x,y = q.body(a,n),t.body(b,n)
        fields = within(text,a,n)
        print("method",j,hex(a),hex(b),x.hex(),y.hex())
        if j < 2:
            assert not fields and x == y
        else:
            assert set(fields) == {6} and fields[6][0] == 2
            assert u.same_code(x,[(6,4)],y)
            src_pool,tgt_pool = dest(q,a,6),dest(t,b,6)
            l,r = raw(q,".rodata",src_pool,16),raw(t,".rodata",tgt_pool,16)
            print("TypeId",hex(src_pool),hex(tgt_pool),l.hex(),r.hex(),l==r)
            assert tgt_pool == 0x453670 and l != r
        assert not u.same_code(x,[(k,4) for k in fields],bytes([y[0]^1])+y[1:])

# The other direct .data operands and the sole non-callsite GOT object in .data.
for b,n,name in [(0x64fee18,4,"rand7COUNTER"),
                   (0x64fee20,32,"registry7globals7GLOBALS"),
                   (0x64fee60,8,"metadata9MAX_LEVEL")]:
    i, = [i for i,(label,ty,value) in enumerate(symbols[q]) if name in label and ty==1]
    a = symbols[q][i][2]
    assert struct.unpack_from("<Q",q.data,q.secs[".symtab"]["offset"]+24*i+16)[0] == n
    assert not within(dyn[t],b-7,n+7) and not within(dyn[q],a-7,n+7)
    x,y = raw(q,".data",a,n),raw(t,".data",b,n)
    assert x == y
    print("static",name,hex(a),hex(b),n,x.hex())
    if n==8:
        assert (8,0,a) in [dyn[q][l] for l,r,i in got if r == 0x64df748] and dyn[t][0x64df748] == (8,0,b)
    else:
        for k in range(0,n,8):
            assert (a+k,b+k) in sites


# Every selected use of this target slot has a literal and a Location.
panic_uses = Counter()
for (a,b,i),uses in sorted(got.items()):
    if b != 0x64e0d10:
        continue
    for f,k in uses:
        s = chosen[f]
        panic_uses[a] += 1
        code = raw(t,".text",f+k-21,21)
        assert code[:3] == bytes.fromhex("488d3d") and code[7:10] == bytes.fromhex("488d15")
        assert code[14] == 0xbe and code[19:] == bytes.fromhex("ff15")
        n = int.from_bytes(code[15:19],"little")
        literal,loc = dest(t,f,k-18),dest(t,f,k-11)
        assert tgt[loc] == src[dest(q,s,k-11)]
        msg = raw(t,".rodata",literal,n)
        assert msg == raw(q,".rodata",dest(q,s,k-18),n)
        assert (msg == b"invalid key") == (dyn[q][a] == (8,0,core_panic))
        print("panic",hex(a),hex(f+k-2),hex(literal),hex(loc),n,msg)
assert {dyn[q][a][2]: n for a,n in panic_uses.items()} == {core_panic:12,std_panic:4}
assert dest(t,0x5c75b60,28) == 0x64ec5c8
kind,index,outer = dyn[q][dest(q,std_panic,28)]
assert (kind,index) == (8,0)
inner = dest(q,outer,5)
assert dyn[t][0x64ec5c8] == (8,0,0x5c78360)
for s,f in ((outer,0x5c78360),(inner,0x5c80340)):
    n,h = q.fdes[s]["end"]-s,t.fdes[f]["end"]-f
    x,y = q.body(s,n),t.body(f,h)
    fields = within(text,s,n)
    assert all(kind in (2,4,9,22,23) and 0<k<=n-4 for k,(kind,i,add) in fields.items())
    mask = [(k,4) for k in fields]
    print("nested",hex(s),hex(f),n,h,u.same_code(x,mask,y),x.hex(),y.hex(),fields)
    if s == outer:
        assert n == h == 9 and set(fields) == {5} and u.same_code(x,mask,y)
        assert dest(t,f,5) == 0x5c80340


# Recheck the prior negative set with a separate linked image. Restrict
# caller claims to the original opt-level 3 probe.
low = u.Image((Path(sys.argv[2])/"base").read_bytes())
symbols[low] = list(low._symtab(".symtab",".strtab"))
dyn[low] = relas(low,".rela.dyn")
statics[low] = relas(low,".rela.data.rel.ro")
texts[low] = relas(low,".rela.text")
extra = locations(low)
index0 = defaultdict(list)
for a,key in extra.items():
    index0[key].append(a)
negative = {b:key for b,key in sorted(tgt.items()) if b not in records}
assert len(negative) == 111 and len(set(negative.values())) == 47
lr = xrefs(low,{a for key in negative.values() for a in index0[key]})
print("supplement",sha256(low.data).hexdigest(),len(negative),len(lr),sum(map(len,lr.values())))
assert all(any(lr[a] for a in index0[key]) for key in negative.values())
records.update(negative)
assert len(records) == 2011 and sum(prior[b][2]==0 for b in records) == 921


def check_location(image, a, b):
    x, y = (raw(e, ".data.rel.ro", v, 24) for e, v in ((image, a), (t, b)))
    assert (extra if image is low else src)[a] == records[b]
    path = records[b][0].encode()
    for e, v in ((image, a), (t, b)):
        start = dyn[e][v][2]
        assert raw(e, ".rodata", start, len(path)) == path
        assert raw(e, ".rodata", start+1, len(path)) != path
    slot = dyn[t][b][2]
    slots = {b: (8, slot)}
    r = dict(offset=0, width=8, kind=8, addend=slot)
    result = bp.compare_data(x, y, [r], slots, b)
    assert result["raw_equal"] and result["non_relocation_bytes"] == 16
    for bad, refs in ((y[:-1], [r]), (y, []), (y, [dict(r, offset=8)]),
                      (y, [dict(r, addend=slot+1)]), (b"\1"+y[1:], [r])):
        try:
            bp.compare_data(x, bad, refs, slots, b)
        except ValueError:
            continue
        raise AssertionError(hex(b))
    for i in range(8, 24):
        bad = y[:i]+bytes([y[i]^1])+y[i+1:]
        assert not bp.compare_data(x, bad, [r], slots, b)["relocation_qualified"]
    return x, [r]


here = Path(__file__).resolve().parent
root = here.parents[2]
rel = here.relative_to(root).as_posix()
write = "--register" in sys.argv
rows = []
blob = bytearray()
offsets = {}
for b, key in records.items():
    assert prior[b][:2] == (24, "panic location")
    edges = sorted(edge for edge in matches[b] if chosen.get(edge[2]) == edge[1])
    if b in negative:
        assert not edges
        image,loads = low,lr
        a = min(v for v in index0[key] if loads[v])
    else:
        image,loads = q,qr
        a = edges[0][0] if edges else min(v for v in by_key[key] if loads[v])
    assert loads[a] and tr[b]
    x, relocations = check_location(image, a, b)
    if (image,a) not in offsets:
        offsets[image,a] = len(blob)
        blob.extend(x)
        print("L", hex(a), hex(dyn[image][a][2]), x.hex(), *key)
    for v, s, f, k in edges:
        assert k+3 in anchors[s, f][2] and dest(q, s, k+3) == v and dest(t, f, k+3) == b
    digest = sha256(x).hexdigest()
    rows.append(dict(address=hex(b), file=key[0], line=key[1], column=key[2],
                     name_address=hex(dyn[t][b][2]), target_body_sha256=digest,
                     source_offset=offsets[image,a], source_body_sha256=digest,
                     source_address=hex(a), source_path_va=hex(dyn[image][a][2]),
                     opt_level=0 if image is low else 3, source_loads=loads[a], loads=tr[b], paired_edges=edges,
                     prior_bytes=prior[b][2], relocations=relocations))
assert sum(len(row["paired_edges"]) for row in rows) == 1991
print("paired LEAs",sum(len(row["paired_edges"]) for row in rows))
print("data", len(rows), len(blob), sha256(blob).hexdigest())
doc = dict(target_sha256=u.SHA256, probe_sha256=sha256(blob).hexdigest(),
           image_sha256=sha256(q.data).hexdigest(), supplemental_sha256=sha256(low.data).hexdigest(), records=rows)
files = {"probe.bin": blob, "records.json": (json.dumps(doc, separators=(",", ":"))+"\n").encode()}
for name, content in files.items():
    if write:
        (here/name).write_bytes(content)
    assert (here/name).read_bytes() == content
    print(name, len(content), sha256(content).hexdigest())


def kept(shard):
    """Registry rows without the extents that other packets on main already register."""
    withdrawn = json.loads((here/"withdrawn.json").read_bytes())
    return dict(shard, data_windows=[w for w in shard["data_windows"] if hex(w["address"]) not in withdrawn])


def shards():
    # Use the existing Location registration routine in an isolated directory.
    # Only metadata and shard assignment change for the linked http-stack source.
    import tempfile
    sys.path.insert(0, str(base/"RE-009-i3910-storage-locations"))
    import locations as emitter
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        emitter.ROOT = Path(tmp)
        emitter.HERE, emitter.REL = here, rel
        emitter.SHARD = "all.json"
        (emitter.ROOT/"research").mkdir()
        idx = emitter.ROOT/"research/data-windows.json"
        idx.write_bytes((root/"research/data-windows.json").read_bytes())
        emitter.register()
        out = json.loads((emitter.ROOT/emitter.SHARD).read_bytes())
        index = json.loads(idx.read_bytes(), object_pairs_hook=bp.unique_object)
        index["shards"].remove(emitter.SHARD)
    groups = {}
    for item, row in zip(out["data_windows"], rows, strict=True):
        dep = "vendored-crates"
        name = f"research/data-windows/dep-{dep}-foundation-http-stack-locations.json"
        item.update(id="node115-http-stack-location-%x" % item["address"],
                    component="foundation", dependency=dep,
                    source_kind=f"rustc 1.95.0 HTTP stack Location opt-level {row['opt_level']}, name addend from #115",
                    boundary_basis="24-byte Location with one RELATIVE path slot, matching length, line, column and decoded LEAs in both images")
        groups.setdefault(name, dict(schema_version=1, windows=[], data_windows=[]))["data_windows"].append(item)
    for name in sorted(groups):
        shard = groups[name]
        if write:
            (root/name).write_text(json.dumps(kept(shard), separators=(",", ":"))+"\n", encoding="utf-8")
        assert bp.load_registry(root, name) == kept(shard)
        if name not in index["shards"]:
            index["shards"].append(name)
        print(name, len(shard["data_windows"]))
    reg = root/"research/data-windows.json"
    if write:
        reg.write_text(json.dumps(index, indent=2)+"\n", encoding="utf-8")
    assert index == json.loads(reg.read_bytes(), object_pairs_hook=bp.unique_object)


shards()


# Change only the locked slab package and its build dependency. Retain
# all primary results above, including the conflicting GOT binding.
old = u.Image((directory/"old").read_bytes())
print("slab",sha256(old.data).hexdigest())
symbols[old] = list(old._symtab(".symtab",".strtab"))
dyn[old] = relas(old,".rela.dyn")
statics[old] = relas(old,".rela.data.rel.ro")
texts[old] = relas(old,".rela.text")
src9 = locations(old)


def compare9(s,f):
    n,h = old.fdes[s]["end"]-s,t.fdes[f]["end"]-f
    fields = within(texts[old],s,n)
    assert all(typ in (2,4,9,22,23) and 0<k<=n-4 for k,(typ,i,add) in fields.items())
    masks = [(k,4) for k in fields]
    x,y = old.body(s,n),t.body(f,h)
    if not u.same_code(x,masks,y):
        return False
    assert not u.same_code(x,masks,y[:-1])
    assert not u.same_code(x,masks,bytes([y[0]^1])+y[1:])
    print("alt",hex(s),hex(f),n,sum(a==b for a,b in zip(x,y)),
          sha256(x).hexdigest(),sha256(y).hexdigest(),u.cause(old.frame(s),t.frame(f)),
          ",".join(f"{k}/{r}" for k,(r,i,add) in fields.items()) or "-")
    return True


found = set()
slots = set()
for (a,b,i),uses in sorted(got.items()):
    if b != 0x64e0d10:
        continue
    for f,k in uses:
        candidates = sorted(s for s,r in old.fdes.items() if r["end"]-s == t.fdes[f]["end"]-f)
        for s in candidates:
            if texts[old].get(s+k,(0,))[0] != 9:
                continue
            if src9.get(dest(old,s,k-11)) != tgt[dest(t,f,k-11)]:
                continue
            if not compare9(s,f):
                continue
            n = int.from_bytes(raw(t,".text",f+k-6,4),"little")
            assert raw(old,".rodata",dest(old,s,k-18),n) == raw(t,".rodata",dest(t,f,k-18),n)
            g = dest(old,s,k)
            name,ty,value = symbols[old][texts[old][s+k][1]]
            assert raw(old,".got",g,8) == bytes(8) and dyn[old][g] == (8,0,value)
            assert ty == 2 and "begin_panic" in name
            print("binding",hex(f),k,hex(g),hex(value),name)
            slots.add((g,value))
            found.add((f,k))
            break
print("slab result",len(found),slots)
(_,begin_panic), = slots
assert len(found) == 16
assert compare9(begin_panic,0x5c75b60)
