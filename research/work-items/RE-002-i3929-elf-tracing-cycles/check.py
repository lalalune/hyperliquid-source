"""Linked tracing-core cycles, target registration xrefs and their paired Rust FDEs."""
import bisect
from collections import Counter, defaultdict
from hashlib import sha256
import json
import lzma
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sys.argv[4:] in ([], ["--register"])
work = Path(sys.argv[1])
base = Path("research/work-items")
rr = ".data.rel.ro"
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def sha(data):
    return sha256(data).hexdigest()


def raw(e, sec, a, n):
    p = e._offset(sec, a)
    assert n > 0 and e._offset(sec, a+n-1) == p+n-1
    return e.data[p:p+n]


def contains(e, sec, a):
    s = e.secs[sec]
    return s["address"] <= a < s["address"] + s["size"]


def relas(e, name):
    s = e.secs[name]
    out = {}
    for p, k, a in struct.iter_unpack("<QQq", raw(e, name, s["address"], s["size"])):
        assert p not in out
        out[p] = (k & 0xffffffff, k >> 32, a)
    return out


def obj(e, sec, a, size, fields):
    assert a % 8 == 0
    data = raw(e, sec, a, size)
    assert {i for i in range(-7, size) if a+i in e.dyn} == set(fields)
    ptr = {}
    for i in fields:
        k, idx, val = e.dyn[a+i]
        assert (k, idx) == (8, 0) and data[i:i+8] == bytes(8)
        ptr[i] = val
    if e is not t:
        assert {i for i in range(-7, size) if a+i in e.absolute} == set(fields)
        for i in fields:
            k, idx, add = e.absolute[a+i]
            assert k == 1 and e.syms[idx][2] + add == ptr[i]
    return data, ptr


def cycle(e, m):
    count = int.from_bytes(raw(e, rr, m+56, 8), "little")
    assert count <= 7
    meta, p = obj(e, rr, m, 120, [16,32,64,72,80,96] + ([48] if count else []))
    words = struct.unpack("<15Q", meta)
    assert words[0] <= 4 and words[1] & 0xffffffff == 1 and words[14] in (1,2)
    site, back = obj(e, ".data", p[64], 24, [0])
    assert back[0] == m and site == bytes(16) + b"\xff" + bytes(7)
    table, methods = obj(e, rr, p[72], 48, [24,32,40])
    assert struct.unpack("<6Q", table) == (0,24,8,0,0,0)
    assert all(v in e.fdes for v in methods.values())
    labels = tuple(raw(e, ".rodata", p[i], words[i//8+1]).decode() for i in (16,32,80,96))
    fields, arr, refs = (), b"", {}
    if count:
        arr, refs = obj(e, rr, p[48], 16*count, range(0,16*count,16))
        fields = tuple(raw(e, ".rodata", a, struct.unpack_from("<Q", arr, i+8)[0]).decode()
                       for i, a in refs.items())
    else:
        assert words[6] == 8
    if words[14] == 1:
        assert labels[0] == f"event {labels[3]}:{words[1] >> 32}"
    return (meta, site, table, arr, labels, fields), (p, back, methods, refs)


t = u.load_target()
t.dyn = relas(t, ".rela.dyn")
t.tag = "node"
print(t.tag, u.SHA256)
target = {p-64: cycle(t,p-64) for p,(k,i,a) in sorted(t.dyn.items())
          if (k,i) == (8,0) and contains(t,rr,p) and contains(t,".data",a)}
assert len(target) == 571
index = defaultdict(list)
probes = {}
for tag, path in [("http", Path(sys.argv[2])/"base"), ("trie", Path(sys.argv[3])/"base"),
                  ("fork", work/"fork.elf"), ("rpc", work/"rpc.elf"), ("errors", work/"errors.elf"),
                  ("yield", work/"pending/base")]:
    e = probes[tag] = u.Image(path.read_bytes())
    e.tag = tag
    e.dyn = relas(e, ".rela.dyn")
    e.absolute = relas(e, ".rela.data.rel.ro") | relas(e, ".rela.data")
    e.syms = list(e._symtab(".symtab", ".strtab"))
    e.text = relas(e, ".rela.text")
    e.starts = sorted(e.fdes)
    e.records = {}
    for a, name in sorted(e.names.items()):
        if "__CALLSITE4META" not in name:
            continue
        data = cycle(e,a)
        assert "__CALLSITE" in e.names[data[1][0][64]]
        e.records[a] = data
        index[data[0]].append((tag,a))
    print(tag, sha(e.data), len(e.records))

matches = {m: index[key] for m,(key,edges) in target.items() if key in index}
print("matched", len(matches), Counter(len(x) for x in matches.values()))
for m,(key,edges) in target.items():
    if m not in matches:
        print("miss", hex(m), key[4], key[5])


def dest(e,p):
    return p+4+struct.unpack("<i",e.body(p,4))[0]


def binding(e, g):
    assert raw(e,".got",g,8) == bytes(8)
    k,i,a = e.dyn[g]
    assert (k,i) == (8,0)
    return a


def trace_paths():
    report = base/"RE-002-i3929-elf-tracing-paths/offline.log"
    assert sha(report.read_bytes()) == "dd3fe750a874e909d7d15dd6399db289f122e91bde3194209528f31c13957551"
    assert binding(t,0x64df768) == 0x5d000d0
    paths = defaultdict(dict)
    lines = report.read_text(encoding="utf-8").split("xref_offsets:bytes\n")[1].split("\nregistration ")[0]
    for row in lines.splitlines():
        start,end,ip,code,m,c,g,path,refs = row.split()
        f,end,ip,m,c,g = (int(x,16) for x in (start,end,ip,m,c,g))
        assert t.fdes[f]["end"] == end and f <= ip <= end-6
        assert bytes.fromhex(code) == t.body(ip,6) and code.startswith("ff15")
        assert dest(t,ip+2) == 0x64df768
        assert target[m][1][0][64] == c and m not in paths[f]
        if g:
            assert binding(t,g) == c
        uses = {}
        for ref in refs.split(","):
            off, hexcode = ref.split(":")
            j = f+int(off,16)
            ins, = cs.disasm(bytes.fromhex(hexcode),j)
            assert f <= j <= end-ins.size and t.body(j,ins.size) == ins.bytes
            assert ins.disp_size == 4 and ins.disp_offset+4 == ins.size and "[rip " in ins.op_str
            where = j+ins.disp_offset
            address = dest(t,where)
            assert address in ({g} if g else {c,c+16})
            uses[where-f] = (9 if g else 2,0 if g else address-c)
        paths[f][m] = (ip+2-f, uses)
    assert len(paths) == 432 and sum(map(len,paths.values())) == 1241
    assert set(target) == {m for group in paths.values() for m in group}
    return paths


def references(e):
    sites = {edges[0][64]:m for m,(_,edges) in e.records.items()}
    refs = defaultdict(dict)
    for p,(k,i,add) in sorted(e.text.items()):
        if k not in (2,9):
            continue
        a = dest(e,p)
        if k == 9:
            if e.dyn.get(a,(None,None,None))[2] not in sites:
                continue
            c = binding(e,a)
            offset = 0
        else:
            offset = 0 if a in sites else 16
            c = a-offset
            if c not in sites:
                continue
        assert e.syms[i][2]+add+4 == c+offset
        s = e.starts[bisect.bisect_right(e.starts,p)-1]
        assert s <= p <= e.fdes[s]["end"]-4
        refs[sites[c]][s,p-s] = (k,offset)
    return refs


paths = trace_paths()
for e in probes.values():
    e.refs = references(e)
    print("xref", e.tag,len(e.refs),sum(map(len,e.refs.values())))


def compare(e,s,f):
    n,h = e.fdes[s]["end"]-s,t.fdes[f]["end"]-f
    x,y = e.body(s,n),t.body(f,h)
    fields = [(i,e.text[s+i][0]) for i in range(n) if s+i in e.text]
    if not all(0 < i <= n-4 and typ in (2,4,9,22,23) for i,typ in fields):
        return None
    masks = [(i,4) for i,_ in fields]
    if not u.same_code(x,masks,y):
        return None
    assert not u.same_code(x,masks,y[:-1])
    assert not u.same_code(x,masks,bytes([y[0]^1])+y[1:])
    return (n,sum(a==b for a,b in zip(x,y)),u.cause(e.frame(s),t.frame(f)),
            sha(x),sha(y),",".join(f"{i}/{typ}" for i,typ in fields) or "-")


def paired(f,group):
    opts = {}
    for m,(ip,uses) in group.items():
        opts[m] = {}
        for tag,a in matches.get(m,[]):
            e = probes[tag]
            by_start = defaultdict(dict)
            for (s,j),row in e.refs[a].items():
                by_start[s][j] = row
            for s,seen in by_start.items():
                if seen != uses or e.fdes[s]["end"]-s != t.fdes[f]["end"]-f:
                    continue
                if e.text.get(s+ip,(0,))[0] != 9:
                    continue
                g = dest(e,s+ip)
                reg = binding(e,g)
                if "DefaultCallsite" not in e.names[reg] or "8register" not in e.names[reg]:
                    continue
                assert e.syms[e.text[s+ip][1]][2] == reg
                assert (tag,s) not in opts[m]
                opts[m][tag,s] = a
    for tag,s in sorted(set.intersection(*(set(v) for v in opts.values()))):
        e = probes[tag]
        result = compare(e,s,f)
        if result:
            yield tag,s,{m: candidates[tag,s] for m,candidates in opts.items()},result


counts = Counter()
choices = defaultdict(set)
registrars = set()
paired_rows = {}
for f, group in sorted(paths.items()):
    hits = list(paired(f,group))
    if not hits:
        continue
    tag,s,assignment,result = hits[0]
    for m in group:
        if len(matches[m]) > 2:
            alternatives = sorted((k,hex(base_va),hex(ids[m])) for k,base_va,ids,_ in hits)
            print("twin",hex(m),hex(f),alternatives)
            assert all(ids[m] == assignment[m] for k,_,ids,_ in hits if k == tag)
    e = probes[tag]
    counts[tag] += 1
    counts["bytes"] += result[0]
    counts["raw"] += result[1]
    counts[result[2]] += 1
    paired_rows[f] = tag,s,assignment
    print("F",tag,hex(s),hex(f),hex(t.fdes[f]["end"]),*result,e.names.get(s,"-"))
    for m,a in assignment.items():
        ip,uses = group[m]
        g = dest(e,s+ip)
        registrars.add((tag,g,binding(e,g)))
        choices[m].add((tag,a))
        counts["paths"] += 1
        counts["uses"] += len(uses)
        print("P",hex(m),hex(a),hex(g),ip,sorted(uses))
for tag,g,reg in sorted(registrars):
    e = probes[tag]
    result = compare(e,reg,0x5d000d0)
    assert result and result[0] == 236
    print("reg",tag,hex(g),hex(reg),result)
print("paired",len(paired_rows),len(choices),counts)
print("ambiguous",[(hex(m),sorted(v)) for m,v in choices.items() if len(v)>1])

assert len(paired_rows) == 255 and len(choices) == 333 and counts["paths"] == 546
assert all(len(v)==1 for v in choices.values())
chosen = {m:next(iter(v)) for m,v in choices.items()}
used = set(chosen.values())
print("sites",len(chosen),len(used))
for m,opts in matches.items():
    if m not in chosen:
        pick = next(v for v in opts if v not in used)
        used.add(pick)
        chosen[m] = pick
print("assigned",Counter(tag for tag,a in chosen.values()))
print("match by build",Counter(tag for opts in matches.values() for tag in sorted({k for k,v in opts})))
for tag,control in [("yield","http"),("errors","rpc")]:
    extra = probes[tag]
    base_keys = Counter(key for key,_ in probes[control].records.values())
    extra_keys = Counter(key for key,_ in extra.records.values())
    assert base_keys <= extra_keys
    added = extra_keys-base_keys
    for m,(key,_) in target.items():
        if key not in added:
            continue
        name,a = chosen[m]
        assert tag == name
        print("added",hex(m),tag,hex(a),key[4][0],extra.names[a])
        for (s,j),(k,off) in sorted(extra.refs[a].items()):
            print("consumer",hex(s),hex(extra.fdes[s]["end"]),j,k,off,hex(dest(extra,s+j)),
                  extra.names.get(s,"-"))
multi = Counter(target[m][0] for m in chosen)
print("twins",Counter(multi.values()),"paired",sum(multi[target[m][0]]>1 for m in choices))
print("bindings",Counter(k for f in paired_rows for ip,uses in paths[f].values() for k,off in uses.values()))
print("paired slots",len({dest(t,f+j) for f in paired_rows for ip,uses in paths[f].values()
                          for j,(k,off) in uses.items() if k == 9}))
tables = defaultdict(set)
for m,(tag,a) in sorted(chosen.items()):
    e = probes[tag]
    p = target[m][1][0]
    q = e.records[a][1][0]
    tables[p[72]].add((tag,q[72],m,a))
print("vt",len(tables))
for b,links in sorted(tables.items()):
    for tag,v in sorted({(tag,v) for tag,v,_,_ in links}):
        e = probes[tag]
        for i in (24,32,40):
            s,f = e.dyn[v+i][2],t.dyn[b+i][2]
            assert {24:"12set_interest",32:"8metadata",40:"15private_type_id"}[i] in e.names[s]
            result = compare(e,s,f)
            assert result and result[0] == {24:24,32:4,40:14}[i]
            if i == 40:
                assert result[-1] == "6/2" and dest(t,f+6) == 0x453670
                pool = dest(e,s+6)
                typ = raw(e,".rodata",pool,16)
                node_type = raw(t,".rodata",0x453670,16)
                print("type",tag,hex(pool),typ.hex(),hex(0x453670),node_type.hex())
                assert typ != node_type
            else:
                assert result[0] == result[1] and result[-1] == "-"
            print("V",hex(b),tag,hex(v),i,hex(s),hex(f),e.fdes[s]["end"]-s,t.fdes[f]["end"]-f,
                  result,e.names[s])


def reject(fn,*args):
    try:
        fn(*args)
    except (AssertionError,ValueError):
        return
    raise AssertionError("accepted mutation")


def validate_slots(b,x,y,edges):
    slots = {b+i:(8,v) for i,v in edges.items()}
    rel = [dict(kind=8,width=8,offset=i,addend=v) for i,v in sorted(edges.items())]
    result = bp.compare_data(x,y,rel,slots,b)
    assert result["raw_equal"] and result["relocation_qualified"]
    reject(bp.compare_data,x,y[:-1],rel,slots,b)
    reject(bp.compare_data,x,y,rel[:-1],slots,b)
    reject(bp.compare_data,x,y,rel,slots,b+1)
    for j,r in enumerate(rel):
        altered = rel.copy()
        altered[j] = dict(r,addend=r["addend"]+1)
        reject(bp.compare_data,x,y,altered,slots,b)
    clean = set(range(len(x))) - {i+j for i in edges for j in range(8)}
    for i in clean:
        bad = y[:i]+bytes([y[i]^1])+y[i+1:]
        assert not bp.compare_data(x,bad,rel,slots,b)["relocation_qualified"]
    return result,rel


def negative_cycle(m):
    key,(p,*_) = target[m]
    for addr,val in ((p[64],m+8),(m+64,p[64]+8),(m+72,p[72]+8)):
        prior = t.dyn[addr]
        try:
            t.dyn[addr] = (8,0,val)
            reject(cycle,t,m)
        finally:
            t.dyn[addr] = prior
    assert cycle(t,m) == target[m]


negative_cycle(0x64133d8)
negative_cycle(0x6461a50)
assert len(used) == len(set(chosen.values()))
assert len(matches) == len(used) == len(chosen) == 568
assert set(target)-set(chosen) == {0x6401378,0x645a180,0x645ccc0}
for m in sorted(set(target)-set(chosen)):
    print("unmatched",hex(m),target[m][0][0].hex(),target[m][1][0])

audit = base/"RE-002-node115-data-objects/objects.tsv.xz"
assert sha(audit.read_bytes()) == "c54a35311bb02f2216852af463835d4f17c5f443daac8d6954b18e4aa8e0ef8b"
prior = {}
with lzma.open(audit,"rt") as file:
    for row in file:
        va,size,kind,compared,owner = row.split("\t")
        prior[int(va,16)] = int(size),kind,int(compared)

spans = {}
for m,(tag,a) in sorted(chosen.items()):
    key,tedges = target[m]
    e = probes[tag]
    src,sedges = e.records[a]
    assert key == src and e.refs[a]
    p,q = tedges[0],sedges[0]
    for j,(trait,b,v,sec) in enumerate([
            ("Metadata",m,a,rr),("DefaultCallsite",p[64],q[64],".data"),
            ("Callsite vtable",p[72],q[72],rr),("Field names",p.get(48),q.get(48),rr)]):
        if b is None:
            assert not key[j] and not v
            continue
        assert raw(e,sec,v,len(src[j])) == src[j]
        assert raw(t,sec,b,len(key[j])) == key[j]
        record = spans.setdefault(b,(trait,sec,key[j],tedges[j],[]))
        assert record[:4] == (trait,sec,src[j],tedges[j])
        record[-1].append((tag,v,m,a,sedges[j]))

rows,checks,blob = [],[],bytearray()
for b,(trait,sec,y,edges,links) in sorted(spans.items()):
    tag,v,m,a,src_edges = links[0]
    e = probes[tag]
    x = raw(e,sec,v,len(y))
    check,rel = validate_slots(b,x,y,edges)
    checks.append(check)
    key = target[m][0]
    line = struct.unpack_from("<I",key[0],12)[0]
    path = key[4][3]
    row = dict(address=hex(b),trait=trait,type=f"{path.split('z_vendor/')[-1]}:{line}",
               section=sec,size=len(y),source_offset=len(blob),ours_sha256=sha(x),node_sha256=sha(y),
               source=tag,source_address=hex(v),source_slots=src_edges,relocations=rel,
               metadata=[hex(link[2]) for link in links])
    if trait == "Metadata":
        row.update(labels=key[4],fields=key[5],symbol=e.names[a],
                   candidates=matches[m],refs=sorted(e.refs[a]),paired=m in choices)
    rows.append(row)
    blob.extend(x)
    print("D",hex(b),tag,hex(v),len(y),trait,x.hex())

for kind in sorted(set(row["trait"] for row in rows)):
    group = [(b,len(y)) for b,(k,sec,y,edges,links) in spans.items() if k == kind]
    exact = [prior[b][2] for b,n in group if b in prior and prior[b][0] == n]
    print("objects",kind,len(group),sum(n for b,n in group),
          "prior same bounds",len(exact),"zero",exact.count(0),"prior bytes",sum(exact))
print("summary",bp.summarize(checks))
assert len(blob) == 86384 and sum(len(row["relocations"]) for row in rows) == 4812

# Substitution within each group preserves every byte and label in the
# payload key. The independently linked caller must reject each wrong copy.
swaps = 0
for m,(tag,a) in sorted(chosen.items()):
    if multi[target[m][0]] == 1:
        continue
    (f,s), = [(f,s) for f,(probe,s,ids) in paired_rows.items() if m in ids]
    e = probes[tag]
    ip,uses = paths[f][m]
    twins = [v for k,v in matches[m] if k == tag]
    assert len(twins) == multi[target[m][0]]
    for v in twins:
        refs = {j:ref for (start,j),ref in e.refs[v].items() if start == s}
        assert (refs == uses) == (a == v)
        if a != v:
            swaps += 1
    print("distinguished",hex(m),hex(f),hex(s),hex(a),sorted(uses),target[m][0][4][0])
assert swaps == 60
print("wrong twin assignments rejected",swaps)


# Two adjacent cold blocks. Their relative branch destinations and the
# full enclosing FDEs are unequal, so inspect the nine instructions
# of interest in place and keep both byte strings.
def cold(e,start,f):
    assert f <= start < start+51 <= e.fdes[f]["end"]
    assert start in {i for i,n,op,args in cs.disasm_lite(e.body(f,e.fdes[f]["end"]-f),f)}
    body = e.body(start,51)
    ops = [(i-start,op) for i,n,op,args in cs.disasm_lite(body,start)]
    assert ops == [(0,"mov"),(7,"call"),(13,"test"),(15,"jne"),(21,"jmp"),
                   (26,"lea"),(33,"lea"),(40,"mov"),(45,"call")]
    if e is not t:
        assert [(i,e.text[start+i][0]) for i in range(51) if start+i in e.text] == [
            (3,9),(9,9),(29,2),(36,2),(47,9)]
    got,reg,msg,loc,panic = (dest(e,start+j) for j in (3,9,29,36,47))
    c = binding(e,got)
    m = e.dyn[c][2]
    key,_ = cycle(e,m)
    assert key == target[0x64582d8][0]
    assert body[40:45] == bytes.fromhex("be22000000")
    text = raw(e,".rodata",msg,34)
    loc_data,ptr = obj(e,rr,loc,24,[0])
    _,n,line,col = struct.unpack("<QQII",loc_data)
    assert (line,col) == (472,33) and raw(e,".rodata",ptr[0],n).decode() == key[4][-1]
    print("cold", e.tag,hex(f),e.fdes[f]["end"]-f,hex(start),body.hex(),
          *(hex(v) for v in (got,c,m,reg,msg,loc,ptr[0],panic)),text)
    return binding(e,reg),binding(e,panic),text,loc_data


y = probes["yield"]
def blocks(e, literal):
    """Every place of the nine-instruction cold block that loads this literal."""
    sec = e.secs[".text"]
    code = e.body(sec["address"], sec["size"])
    order = sorted(e.fdes)
    at = code.find(b"\xbe\x22\0\0\0\xff\x15")
    while at >= 0:
        start = sec["address"]+at-40
        f = order[bisect.bisect_right(order, start)-1]
        if start >= f and code[at-14:at-11] == b"\x48\x8d\x3d":
            msg = dest(e, start+29)
            if contains(e, ".rodata", msg) and raw(e, ".rodata", msg, 34) == literal:
                yield start, f
        at = code.find(b"\xbe\x22\0\0\0\xff\x15", at+1)


c,d,*theirs = cold(t,0x2b72863,0x2b716f0)
def callsite(e,start):
    try:
        return cycle(e,e.dyn[binding(e,dest(e,start+3))][2])[0]
    except (AssertionError,KeyError,ValueError):
        return None


# Only one block with this message loads the line 472 callsite.
place, = ((i,f) for i,f in blocks(y,theirs[0]) if callsite(y,i) == target[0x64582d8][0])
a,b,*ours = cold(y,*place)
assert ours == theirs and c == 0x5d000d0
for s,f in ((a,c),(b,d)):
    result = compare(y,s,f)
    assert result
    print("cold helper",hex(s),hex(f),y.names[s],result)


def register(write):
    here = Path(__file__).resolve().parent
    root = here.parents[2]
    rel = here.relative_to(root).as_posix()
    sys.path.insert(0,str(base/"RE-006-i3915-orderbook-expected-vtables"))
    import vtables
    # Use the RELATIVE data emitter with this family's object shapes.
    vtables.REL = rel
    basis = {
        "Metadata": "120-byte tracing metadata, named strings, ordered fields and back-edge",
        "DefaultCallsite": "24-byte tracing callsite with interest at +16 and metadata pointer",
        "Callsite vtable": "48-byte DefaultCallsite table with three FDEs and null drop",
        "Field names": "Complete ordered &str array sized by the metadata field count",
    }
    vtables.LABELS = {k:"tracing "+k+" for %s (%s)" for k in basis}
    shard = vtables.shard([dict(r, component=vtables.REGISTERED[0]) for r in rows])
    for item,row in zip(shard["data_windows"],rows,strict=True):
        item.update(id="node115-tracing-%x" % item["address"],component="foundation",
                    dependency="vendored-crates",section=row["section"],size=row["size"],
                    boundary_basis=basis[row["trait"]],
                    source_kind="rustc 1.95.0 linked tracing-core cycle, "+row["source"]+" probe")
        item["source"].update(path=rel+"/probe.bin",length=row["size"])
        item["relocations"]["pointer"][0] = "records"
    doc = dict(target_sha256=u.SHA256,images={tag:sha(e.data) for tag,e in probes.items()},records=rows)
    files = {rel+"/probe.bin":blob,rel+"/records.json":(json.dumps(doc,separators=(",",":"))+"\n").encode()}
    index = root/"research/data-windows.json"
    name = "research/data-windows/dep-vendored-crates-foundation-tracing.json"
    reg = json.loads(index.read_bytes(),object_pairs_hook=bp.unique_object)
    assert reg["targets"]["node115"]["sha256"] == u.SHA256
    if write:
        for path,data in files.items():
            (root/path).write_bytes(data)
            reg["evidence_sha256"][path] = sha(data)
        (root/name).write_text(json.dumps(shard,separators=(",",":"))+"\n", encoding="utf-8")
        if name not in reg["shards"]:
            reg["shards"].append(name)
        index.write_text(json.dumps(reg,indent=2)+"\n", encoding="utf-8")
    for path,data in files.items():
        assert (root/path).read_bytes() == data and reg["evidence_sha256"][path] == sha(data)
        print(path,len(data),sha(data))
    assert name in reg["shards"] and bp.load_registry(root,name) == shard


register("--register" in sys.argv)
