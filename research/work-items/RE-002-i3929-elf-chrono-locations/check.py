"""Compare Rust chrono Locations emitted in a linked PIE and the callers that take their addresses."""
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
assert sys.argv[2:] in ([], ["--register"], ["--control"])
control = "--control" in sys.argv
base = Path("research/work-items")
t = u.load_target()
directory = Path(sys.argv[1])
q = u.Image((directory/("four" if control else "base")).read_bytes())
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
        if not path.endswith(b".rs") or not path.startswith(b"/home/ubuntu/hl/code_Mainnet/z_vendor/chrono/src/"):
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
print("miss", len(tgt)-len(records), Counter(k for b,k in tgt.items() if b not in records))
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
chosen = {}
for s, f in sorted(anchors):
    chosen.setdefault(f, s)
counts = Counter()
for f, s in sorted(chosen.items()):
    n, equal, fields = anchors[s, f]
    x, y = q.body(s, n), t.body(f, n)
    masks = [(k, 4) for k in fields]
    assert all(typ in {2, 4, 9} for typ, i, add in fields.values())
    assert all(0 < k <= n-4 for k in fields)
    assert all(k+4 <= j for k,j in zip(fields,list(fields)[1:]))
    assert not u.same_code(x, masks, y[:-1])
    assert not u.same_code(x, masks, bytes([y[0]^1])+y[1:])
    operands = set()
    for ins in cs.disasm(y, f):
        # With a 66 prefix Capstone can report disp_size 2 for a disp32.
        if "[rip " in ins.op_str and ins.disp_offset + 4 == ins.size:
            assert struct.unpack_from("<i", ins.bytes, ins.disp_offset)[0] == ins.disp
            operands.add(ins.address-f+ins.disp_offset)
        if ins.imm_size == 4:
            operands.add(ins.address-f+ins.imm_offset)
    assert set(fields) <= operands, (hex(f),set(fields)-operands)
    why = u.cause(q.frame(s), t.frame(f))
    counts.update({"bytes":n, "raw":equal, "fields":len(fields), why:1})
    print("F",hex(s),hex(f),hex(f+n),hex(t.fdes[f]["fde"]),why,equal,
          sha256(x).hexdigest(),sha256(y).hexdigest(),
          ",".join(f"{k}/{r}" for k,(r,i,add) in fields.items()),q.names.get(s))
print("distinct callers", counts)
print("with selected pairs",sum(any(chosen[f] == s for a,s,f,k in edges) for edges in matches.values()))

assert len(tgt) == len(tr) == len(records) == 167 and len(set(tgt.values())) == 127
assert sum(map(len,tr.values())) == 301 and len({f for uses in tr.values() for f,_ in uses}) == 117
assert sum(prior[b][2] == 0 for b in tgt) == 108
if control:
    assert {k: counts[k] for k in ("bytes", "fields", "equal", "padding",)} == dict(bytes=128722, fields=2346, equal=51, padding=6)
    assert len(matches) == 151 and len(chosen) == 57
    assert not {0x14ccb40,0x16e37c0,0x2cd41d0,0x41c9110,0x474c7c0,0x581e350} & chosen.keys()
    sys.exit(0)
assert {k: counts[k] for k in ("bytes", "fields", "equal", "padding",)} == dict(bytes=137677, fields=2436, equal=51, padding=11)
assert len(matches) == 161 and len(chosen) == 62
print("paired edges",sum(sum(chosen[f] == s for a,s,f,k in refs) for refs in matches.values()))
print("selected types",Counter(r for f,s in chosen.items() for r,i,add in anchors[s,f][2].values()))
for f,s in sorted(chosen.items()):
    for alt,g in anchors:
        if g == f and alt != s:
            print("alternative",hex(f),hex(s),hex(alt))
print("unpaired FDEs", " ".join(map(hex,sorted({f for uses in tr.values() for f,_ in uses}-chosen.keys()))))
# Follow every GOTPCREL field in the linked caller pairs. Keep helper
# comparisons separate, since one body can also be a caller or a shared method.
got = defaultdict(list)
for f, s in sorted(chosen.items()):
    for k, (typ, i, add) in anchors[s,f][2].items():
        if typ != 9:
            continue
        assert add == -4
        got[dest(q,s,k),dest(t,f,k),i].append((f,k))

# Resolve indirect bindings, direct callees and references to RELRO independently.
imports = {e:list(e._symtab(".dynsym",".dynstr")) for e in (q,t)}
helpers = {}
kinds = defaultdict(set)


def helper(s, f, kind):
    kinds[kind].add((s,f))
    if (s,f) in helpers:
        return
    if s not in q.fdes or f not in t.fdes:
        print("no frame", hex(s), hex(f), kind, q.names.get(s))
        helpers[s,f] = False
        return
    n,h = q.fdes[s]["end"]-s,t.fdes[f]["end"]-f
    x,y = q.body(s,n),t.body(f,h)
    fields = within(text,s,n)
    masks = [(k,4) for k in fields]
    same = u.same_code(x,masks,y)
    if n == h:
        assert all(typ in {2,4,9,22,23,41,42} and 0 < k <= n-4 for k,(typ,i,add) in fields.items())
        assert all(k+4 <= j for k,j in zip(fields,list(fields)[1:]))
        assert not u.same_code(x,masks,bytes([y[0]^1])+y[1:])
        assert not u.same_code(x,masks,y[:-1])
        if not same:
            masked = {j for k in fields for j in range(k,k+4)}
            print("nonfield",hex(s),hex(f),[(j,u,v) for j,(u,v) in enumerate(zip(x,y)) if u!=v and j not in masked])
    print("H",hex(s),hex(f),n,h,same,u.cause(q.frame(s),t.frame(f)),
          sum(a==b for a,b in zip(x,y)) if n==h else "range",
          sha256(x).hexdigest(),sha256(y).hexdigest(),
          ",".join(f"{k}/{r}" for k,(r,i,add) in fields.items()),q.names.get(s))
    helpers[s,f] = same


def sites(uses):
    return ",".join(f"{hex(f)}+{k}" for f,k in uses)


assert len(got) == len({b for a,b,i in got}) == len({a for a,b,i in got}) == 53
assert sum(map(len,got.values())) == 692
for (a,b,i),uses in sorted(got.items()):
    name,ty,value = symbols[q][i]
    assert raw(q,".got",a,8) == raw(t,".got",b,8) == bytes(8)
    print("G",hex(a),hex(b),dyn[q][a],dyn[t][b],name,sites(uses))
    if dyn[q][a][0] == 6:
        for e,p in ((q,a),(t,b)):
            typ,idx,add = dyn[e][p]
            assert typ == 6 and add == 0 and imports[e][idx][0] == name
        assert name in {"memcpy","bcmp"}
        continue
    assert dyn[q][a][:2] == dyn[t][b][:2] == (8,0)
    s,f = dyn[q][a][2],dyn[t][b][2]
    assert value == s
    if ty == 2:
        helper(s,f,"got")
    else:
        assert ty == 1 and "WHITESPACE_MAP" in name
        assert raw(q,".rodata",s,256) == raw(t,".rodata",f,256)


def section(e,p):
    for name in (".text",".plt",".data.rel.ro",".rodata",".got"):
        sec = e.secs[name]
        if sec["address"] <= p < sec["address"]+sec["size"]:
            return name
    raise AssertionError(hex(p))


def plt(e,a):
    assert raw(e,".plt",a,2) == bytes.fromhex("ff25")
    ptr = a+6+struct.unpack("<i",raw(e,".plt",a+2,4))[0]
    typ,i,add = relas(e,".rela.plt")[ptr]
    assert typ == 7 and add == 0
    return imports[e][i][0]


targets = defaultdict(list)
for f,s in sorted(chosen.items()):
    for k,(typ,i,add) in anchors[s,f][2].items():
        if typ == 9:
            continue
        a,b = dest(q,s,k),dest(t,f,k)
        sec = section(q,a)
        assert section(t,b) == sec
        targets[typ,sec,a,b].append((f,k))
print("destinations",Counter((x,y) for x,y,a,b in targets))
print("uses",Counter((x,y) for (x,y,a,b),uses in targets.items() for _ in uses))
links = {}
for (typ,sec,a,b),uses in sorted(targets.items()):
    print("P",typ,sec,hex(a),hex(b),sites(uses))
    if sec == ".plt":
        assert plt(q,a) == plt(t,b) == "_Unwind_Resume"
    if sec == ".text":
        helper(a,b,"direct")
    if sec == ".data.rel.ro":
        if b in tgt:
            assert src[a] == tgt[b]
        else:
            assert b not in links
            links[b] = a

# Independent array lengths from chrono 0.4.38 format/{parse,strftime}.rs.
items = {0x6404588:7, 0x6404648:9, 0x6404738:7, 0x6404828:4, 0x6404888:4,
         0x64048e8:2, 0x6404918:4, 0x6404978:4, 0x6404b28:5, 0x6404ba0:5, 0x6404c18:13}
tails = {b+24 for b in (0x6404738,0x6404b28,0x6404ba0,0x6404c18)}
for b in sorted(tails):
    assert links[b] == links[b-24]+24
assert len(links) == 50
totals = Counter()
intervals = []
for b,a in sorted(links.items()):
    if b in tails:
        continue
    if b == 0x64050b0:
        # The empty May slice splits the historical partition.
        n,kind = 12*16,"string slices"
    elif b in items:
        n,kind = 24*items[b],"items"
    else:
        n,kind,_ = prior[b]
    x,y = (raw(e,".data.rel.ro",v,n) for e,v in ((q,a),(t,b)))
    assert x == y, hex(b)
    left,right = within(dyn[q],a,n),within(dyn[t],b,n)
    assert left.keys() == right.keys() == within(statics[q],a,n).keys()
    assert all(0 <= k <= n-8 and k%8 == 0 for k in left)
    rr = [dict(offset=k,width=8,kind=8,addend=right[k][2]) for k in right]
    slots = {b+k:(8,right[k][2]) for k in right}
    assert bp.compare_data(x,y,rr,slots,b)["raw_equal"]
    for bad,refs in ((y[:-1],rr),(y,rr[1:]),(y,[dict(rr[0],addend=rr[0]["addend"]+1)]+rr[1:])):
        try:
            bp.compare_data(x,bad,refs,slots,b)
        except ValueError:
            continue
        raise AssertionError(hex(b))
    if kind == "items":
        print("I",hex(b),n//24,",".join(x[j:j+3].hex() for j in range(0,n,24)))
        assert all(k%24 == 8 for k in left)
        for j in range(0,n,24):
            bad = y[:j]+bytes([y[j]^1])+y[j+1:]
            assert not bp.compare_data(x,bad,rr,slots,b)["relocation_qualified"]
    if b == 0x64050b0:
        assert set(left) == set(range(0,n,16))-{64} and struct.unpack_from("<QQ",y,64) == (1,0)
    print("R",hex(a),hex(b),n,kind,x.hex())
    intervals.append((b,b+n))
    totals[kind] += 1
    totals["bytes"] += n
    totals["slots"] += len(left)
    for k in left:
        assert left[k][:2] == right[k][:2] == (8,0)
        s,f = left[k][2],right[k][2]
        typ,i,add = statics[q][a+k]
        assert typ == 1 and symbols[q][i][2]+add == s
        print("D",hex(b),k,hex(s),hex(f),end=" ")
        if kind == "Rust vtable":
            print(q.names.get(s))
            helper(s,f,"vtable")
        else:
            length = struct.unpack_from("<Q", x, k+8)[0]
            assert 0 < length < 256
            z = raw(q,".rodata",s,length)
            assert z == raw(t,".rodata",f,length)
            assert z != raw(t,".rodata",f+1,length)
            print(z)
intervals.extend((b,b+24) for b in tgt)
intervals.sort()
assert all(e<=j for (_,e),(j,_) in zip(intervals,intervals[1:]))
assert len(intervals) == 213 and sum(e-b for b,e in intervals) == 9872
historical = defaultdict(Counter)
for b,a in sorted(links.items()):
    if b in tails:
        continue
    end = dict(intervals)[b]
    group = "items" if b in items else prior[b][1]
    while b < end:
        n,_,used = prior[b]
        historical[group].update({"records":1,"bytes":n,"prior":used,"zero":n if used == 0 else 0})
        b += n
    assert b == end
for group,summary in sorted(historical.items()):
    print("audit",group,summary)
print("other RELRO",totals)
for group,pairs in sorted(kinds.items()):
    print("helpers",group,len(pairs),sum(helpers[p] for p in pairs))
print("union",len(helpers),sum(helpers.values()))

assert totals == {"bytes":5864,"slots":300,"items":11,"string slices":26,"Rust vtable":8,"panic location":1}
assert len(helpers) == len({f for s,f in helpers}) == 159 and sum(helpers.values()) == 155
print("also callers",len(chosen.keys() & {f for s,f in helpers}))
print("distinct items",sum(items.values()),sum(len(within(dyn[t],b,n*24)) for b,n in items.items()))

def check_location(image, a, b):
    x, y = (raw(e, ".data.rel.ro", v, 24) for e, v in ((image, a), (t, b)))
    assert src[a] == records[b]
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
    edges = sorted(edge for edge in matches[b] if chosen[edge[2]] == edge[1])
    image, loads = q, qr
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
                     opt_level=3, source_loads=loads[a], loads=tr[b], paired_edges=edges,
                     prior_bytes=prior[b][2], relocations=relocations))
assert sum(len(row["paired_edges"]) for row in rows) == 210
print("data", len(rows), len(blob), sha256(blob).hexdigest())
doc = dict(target_sha256=u.SHA256, probe_sha256=sha256(blob).hexdigest(),
           image_sha256=sha256(q.data).hexdigest(), records=rows)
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
    # Only metadata and shard assignment change for the linked chrono source.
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
        name = f"research/data-windows/dep-{dep}-foundation-chrono-locations.json"
        item.update(id="node115-chrono-location-%x" % item["address"],
                    component="foundation", dependency=dep,
                    source_kind=f"rustc 1.95.0 chrono 0.4.38 Location opt-level {row['opt_level']}, name addend from #115",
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
# Follow the tz_info::Error Debug callback even though this build has a
# different prologue. Check the separate archived object against #115.
def tz_error():
    kind,index,s = dyn[q][links[0x6405938]+24]
    f = 0x162bc50
    assert (kind,index) == (8,0) and not helpers[s,f]
    assert dyn[t][0x6405950] == (8,0,f)
    assert (q.fdes[s]["end"]-s,t.fdes[f]["end"]-f) == (1505,1504)
    w, = (w for w in json.loads(Path("research/byte-windows/dep-vendored-crates-01.json").read_bytes())["windows"]
          if w["start"] == f)
    prior = Path("research/work-items/RE-002-node115-thinlto-std-vendor-census")
    r, = (r for r in json.loads((prior/"census.json").read_bytes())["records"] if r["start"] == f)
    assert r["end"] == w["end"] == f+1504 and "tz_info..Error" in r["symbol"]
    offset = w["source"]["offset"]
    x = (prior/"bodies.bin").read_bytes()[offset:offset+1504]
    y = t.body(f,1504)
    assert sha256(x).hexdigest() == r["source_body_sha256"] == "b8c905b309de5e187bb10a962679b460f062f47d28a90631b2d648b111cb35b4"
    assert sha256(y).hexdigest() == r["target_body_sha256"]
    fields = [(v["offset"],v["kind"]) for v in r["relocations"]]
    mask = [(j,4) for j,_ in fields]
    assert all(v["width"] == 4 and v["addend"] == -4 for v in r["relocations"])
    assert u.same_code(x,mask,y) and not u.same_code(x,mask,y[:-1])
    assert not u.same_code(x,mask,bytes([y[0]^1])+y[1:])
    print("archived",hex(f),offset,sha256(x).hexdigest(),sha256(y).hexdigest(),
          sum(i==j for i,j in zip(x,y)),len(fields))
    print("prologues",q.body(s,1505)[:17].hex(),y[:15].hex())
    linked = within(text,s,1505)
    assert len(fields) == len(linked) == 44
    counts = Counter()
    for (k,kind),(j,(typ,i,add)) in zip(fields,linked.items(),strict=True):
        a,b = dest(q,s,j),dest(t,f,k)
        print("T",j,k,typ,kind,hex(a),hex(b),section(q,a),section(t,b))
        counts[section(t,b)] += 1
        if kind == 4:
            if typ == 9:
                assert b == 0x1629680 and dyn[q][a][:2] == (8,0)
                a = inner = dyn[q][a][2]
            else:
                assert typ == 4
            helper(a,b,"debug")
        else:
            assert typ == kind == 2 and section(q,a) == section(t,b)
            if section(t,b) == ".data.rel.ro":
                assert b == 0x64078f8
                adapter = a
    print("nested destinations",counts)
    a,b = adapter,0x64078f8
    assert raw(q,".data.rel.ro",a,48) == raw(t,".data.rel.ro",b,48)
    assert within(dyn[t],b,48).keys() == within(dyn[q],a,48).keys() == {24,32,40}
    for j in (24,32,40):
        assert dyn[q][a+j][:2] == dyn[t][b+j][:2] == (8,0)
        left,right = dyn[q][a+j][2],dyn[t][b+j][2]
        assert "PadAdapter" in q.names[left]
        print("pad",j,hex(left),hex(right))
        helper(left,right,"pad")
    for group in ("debug","pad"):
        pairs = kinds[group]
        print("nested helpers",group,len(pairs),sum(helpers[p] for p in pairs))
    return s,inner


error_fmt,inner = tz_error()
stub = 0x1629680
assert t.fdes[stub]["end"] == stub+9
assert t.body(stub,9)[:5] == bytes.fromhex("488b3fff25")
slot = dest(t,stub,5)
assert slot == 0x64e1878 and dyn[t][slot][:2] == (8,0)
assert raw(t,".got",slot,8) == bytes(8)
print("adapter",hex(stub),t.body(stub,9).hex(),hex(slot),hex(dyn[t][slot][2]))
helper(inner,dyn[t][slot][2],"inner")
assert dyn[t][slot][2] == 0x5ca7ea0 and helpers[inner,0x5ca7ea0]
assert len(kinds["pad"]) == 3 and {b for a,b in kinds["pad"]} == {0x1686bd0,0x1686b70,0x168aa10}
assert all(helpers[p] for p in kinds["pad"])
assert raw(t,".text",0x162bfb9,9).hex() == "488d7c24084889dee8"
assert raw(q,".text",error_fmt+0x36c,8).hex() == "4c89f74889deff15"
