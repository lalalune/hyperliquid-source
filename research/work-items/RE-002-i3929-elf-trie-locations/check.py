"""Compare Rust alloy-trie Locations emitted in a linked PIE and the callers that take their addresses."""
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
assert sys.argv[2:] in ([], ["--register"], ["--bytes-1.11.1"], ["--allocator"])
profiling = "--allocator" in sys.argv
older = profiling or "--bytes-1.11.1" in sys.argv
base = Path("research/work-items")
t = u.load_target()
directory = Path(sys.argv[1])
q = u.Image((directory/("allocator" if profiling else "older" if older else "base")).read_bytes())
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


small = u.Image((directory/"o0").read_bytes())
print("ordered root and leaf", sha256(small.data).hexdigest())
symbols = {e: list(e._symtab(".symtab", ".strtab")) for e in (q,small)}
dyn = {e: relas(e, ".rela.dyn") for e in (q,small,t)}
statics = {e: relas(e, ".rela.data.rel.ro") for e in (q,small)}
texts = {e: relas(e, ".rela.text") for e in (q,small)}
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
        if not path.endswith(b".rs") or not path.startswith(b"/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-trie/src/"):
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
print("caller pairs", len(anchors), len(matches), len(set(f for s,f in anchors)), Counter(k for n,eq,fields in anchors.values() for k,i,a in fields.values()))
print("sizes", sum(n for n,eq,fields in anchors.values()), sum(eq for n,eq,fields in anchors.values()), sum(len(fields) for n,eq,fields in anchors.values()))
chosen = {}
for s, f in sorted(anchors):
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

assert {k: counts[k] for k in ("bytes", "fields", "equal", "padding",)} == dict(bytes=23754, fields=484, equal=22, padding=2)
assert len(matches) == 40 and len(tgt) == len(tr) == 199
assert len(set(tgt.values())) == 54 and sum(map(len, tr.values())) == 220
extras = tgt.keys()-records.keys()
assert extras == {0x63f5270, 0x63f5288, 0x6485798, 0x64857b0}
fallback = locations(small)
for b in sorted(extras):
    key = tgt[b]
    records[b] = key
    by_key[key] = sorted(a for a,k in fallback.items() if k == key)
    assert by_key[key], key
small_refs = xrefs(small, {a for b in extras for a in by_key[tgt[b]]})
for b in sorted(extras):
    print("extra", hex(b), tgt[b], [(hex(f),hex(ip)) for f,ip in tr[b]],
          [(hex(a),small_refs[a]) for a in by_key[tgt[b]]])
assert sum(prior[b][2]==0 for b in records) == 187
# Preserve the previous object study's denominator and compare every LEA.
old = base/"RE-002-i3929-elf-retained-proof/locations.log"
previous = {tuple(int(tokens[j],16) for j in (1,5,8))
            for line in old.read_text(encoding="utf-8").splitlines() if line.startswith("ref ")
            for tokens in [line.split()]}
assert len(previous) == 208
assert previous == {(b,f,ip) for b in records if prior[b][2]==0 for f,ip in tr[b]}
print("additional LEAs", [(hex(b),hex(f),hex(ip)) for b in records
                           for f,ip in tr[b] if (b,f,ip) not in previous])


# Follow every GOTPCREL field in the linked caller pairs. Keep helper
# comparisons separate, since one body can also be a caller or a shared method.
got = defaultdict(list)
for f, s in sorted(chosen.items()):
    for k, (typ, i, add) in anchors[s,f][2].items():
        if typ != 9:
            continue
        assert add == -4
        got[dest(q,s,k),dest(t,f,k),i].append((f,k))
assert len(got) == len({b for a,b,i in got}) == len({a for a,b,i in got}) == 27
assert sum(map(len,got.values())) == 251
imports = {e:list(e._symtab(".dynsym",".dynstr")) for e in (q,t)}
helpers = {}


def check_allocator(s,f,fields):
    # Compare observed bindings against the earlier independent placement record.
    path = base/"RE-002-node115-jemalloc-source-link/linked-comparison.json"
    assert sha256(path.read_bytes()).hexdigest() == "9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0"
    doc = json.loads(path.read_bytes())
    assert doc["target_sha256"] == u.SHA256
    record, = (v for v in doc["records"] if v["start"] == f)
    build, = record["builds"]
    assert record["end"] == t.fdes[f]["end"] and len(fields) == len(build["fields"]) == 4
    assert q.names[s] == build["symbol"]
    for k,typ,name,target,add in build["fields"]:
        kind,i,delta = fields[k]
        label,ty,value = symbols[q][i]
        assert (kind,label,delta) == (typ,name,add) and add == -4
        if kind == 22:
            assert ty == 6 and target == -4264
            assert struct.unpack("<i",raw(t,".text",f+k,4))[0] == target
            assert raw(q,".tdata",q.secs[".tdata"]["address"]+value,2632) == raw(
                t,".tdata",t.secs[".tdata"]["address"]+t.secs[".tdata"]["size"]-2632,2632)
        else:
            assert dest(q,s,k) == value and dest(t,f,k) == target
            if kind == 42:
                assert raw(t,".text",f+k-3,2) in (b"\x48\x8d",b"\x4c\x8d")
                t._offset(".bss",target)
            else:
                assert kind == 4 and target in t.fdes
        print("A",hex(f),k,kind,name,hex(value),hex(target),raw(q,".text",s+k,4).hex(),raw(t,".text",f+k,4).hex())


def trace_tls(s,f,fields):
    # Distinguish a TLS code-generation difference from an initializer difference.
    folder = base/"RE-002-node115-tracing-log-link"
    data = (folder/"linked-comparison.json").read_bytes()
    assert sha256(data).hexdigest() == "45d1c8474314488b93a230d4b7ed946f01395fd3066ba1b283a1671138a0a122"
    doc = json.loads(data)
    assert doc["target_sha256"] == u.SHA256 and f == 0x5cffdc0
    row, = (r for r in doc["records"] if r["start"] == f)
    assert row["end"] == f+413 and q.fdes[s]["end"] == s+409
    linked = (folder/"linked-text.bin").read_bytes()
    assert sha256(linked).hexdigest() == doc["text_layout"]["sha256"]
    assert linked[f-0x5cff6a0:f-0x5cff6a0+413] == t.body(f,413)
    typ,i,add = fields[44]
    name,ty,offset = symbols[q][i]
    assert (typ,ty,add) == (22,6,-4) and "CURRENT_STATE" in name
    paired = row["builds"][0]["paired_fields"]
    assert name.startswith(paired[0][2]) and [k[:2] for k in paired] == [[46,19],[54,4]]
    tls = doc["tls"]
    assert t.body(f+42,16).hex() == tls["relaxed"]
    assert q.body(s+41,3) == bytes.fromhex("49c7c7")
    for e,idx,ip in ((q,offset,s+44),(t,tls["index"],f+54)):
        first = e.secs[".tdata"]["address"]
        initial = raw(e,".tdata",first+idx,48)
        assert sha256(initial).hexdigest() == tls["value_sha256"]
        start = struct.unpack_from("<Q",e.data,32)[0]
        size,count = struct.unpack_from("<HH",e.data,54)
        ph, = (ph for n in range(count)
               if (ph:=struct.unpack_from("<IIQQQQQQ",e.data,start+n*size))[0] == 7)
        assert ph[3] == first and ph[6] % ph[7] == 0
        displacement, = struct.unpack("<i",e.body(ip,4))
        assert displacement == idx-ph[6]
        assert raw(e,".tdata",first+idx+8,48) != initial
        print("TLS",hex(ip),idx,ph[6],displacement,initial.hex())


def helper(s,f):
    if (s,f) in helpers:
        return helpers[s,f]
    n,h = q.fdes[s]["end"]-s,t.fdes[f]["end"]-f
    x,y = q.body(s,n),t.body(f,h)
    fields = within(text,s,n)
    masks = [(k,4) for k in fields]
    same = u.same_code(x,masks,y)
    if profiling and f == 0x5cffdc0:
        trace_tls(s,f,fields)
    if n == h:
        allowed = {2,4,9}
        if f in {0x6355830,0x635de30}:
            assert profiling and same
            check_allocator(s,f,fields)
            allowed = {4,22,42}
        assert all(typ in allowed and 0 < k <= n-4 for k,(typ,i,add) in fields.items())
        assert all(k+4 <= j for k,j in zip(fields,list(fields)[1:]))
        assert not u.same_code(x,masks,bytes([y[0]^1])+y[1:])
    print("H",hex(s),hex(f),n,h,same,u.cause(q.frame(s),t.frame(f)),
          sum(a==b for a,b in zip(x,y)) if n==h else "range",
          sha256(x).hexdigest(),sha256(y).hexdigest(),
          ",".join(f"{k}/{r}" for k,(r,i,add) in fields.items()),q.names.get(s))
    helpers[s,f] = same
    return same

def relative(a,b):
    assert dyn[q][a][:2] == dyn[t][b][:2] == (8,0)
    return dyn[q][a][2],dyn[t][b][2]

cases = Counter()
for (a,b,i),uses in sorted(got.items()):
    name,ty,value = symbols[q][i]
    assert raw(q,".got",a,8) == raw(t,".got",b,8) == bytes(8)
    print("G",hex(a),hex(b),dyn[q][a],dyn[t][b],name,
          ",".join(f"{hex(f)}+{k}" for f,k in uses))
    if dyn[q][a][0] == 6:
        for e,p in ((q,a),(t,b)):
            typ,idx,add = dyn[e][p]
            assert typ == 6 and add == 0 and imports[e][idx][0] == name
        assert name in {"memcpy","memset"}
        cases["import"] += 1
        continue
    s,f = relative(a,b)
    assert value == s
    if ty == 2:
        cases["same" if helper(s,f) else "different"] += 1
    elif "PROMOTABLE_" in name:
        assert ty == 1 and ("EVEN" in name) == (f == 0x64040e8)
        assert f in {0x64040c0,0x64040e8}
        assert raw(q,".data.rel.ro",s,40) == raw(t,".data.rel.ro",f,40) == bytes(40)
        for j in range(0,40,8):
            method,target = relative(s+j,f+j)
            typ,idx,add = statics[q][s+j]
            assert typ == 1 and symbols[q][idx][2]+add == method
            print("B",hex(s+j),hex(f+j),hex(method),hex(target))
            operation = ("clone","to_vec","to_mut","is_unique","drop")[j//8]
            variant = "" if j == 24 else ("even_" if "EVEN" in name else "odd_")
            assert "promotable_"+variant+operation in q.names[method]
            assert helper(method,target) == (older or j in {0,24})
        cases["bytes"] += 1
    elif "__CALLSITE" in name:
        assert raw(q,".data",s,24) == raw(t,".data",f,24)
        m,r = relative(s,f)
        assert relative(m+64,r+64) == (s,f)
        assert raw(q,".data.rel.ro",m,120) == raw(t,".data.rel.ro",r,120)
        print("C",hex(s),hex(f),hex(m),hex(r),raw(t,".data",f,24).hex())
        cases["cycle"] += 1
    elif "MAX_LEVEL" in name:
        assert raw(q,".data",s,8) == raw(t,".data",f,8)
        cases["level"] += 1
    else:
        assert "SLICE_MASKS" in name and f == 0x93ee98
        assert raw(q,".rodata",s,2080) == raw(t,".rodata",f,2080)
        cases["mask"] += 1
print("bindings", cases, "method pairs",len(helpers),sum(helpers.values()))
assert cases == {"import":2, "same":16 if profiling else 14, "different":1 if profiling else 3, "bytes":2, "cycle":4, "level":1, "mask":1}


if older:
    # The two table users share one method. Count that comparison once.
    pairs = {(dyn[q][dyn[q][a][2]+j][2],dyn[t][dyn[t][b][2]+j][2])
             for a,b,i in got if b in {0x64df8c0,0x64df8c8} for j in range(0,40,8)}
    assert len(pairs) == 9 and all(helpers[pair] for pair in pairs)
    total = Counter()
    for s,f in sorted(pairs):
        n = t.fdes[f]["end"]-f
        assert u.cause(q.frame(s),t.frame(f)) == "equal"
        total.update({"bytes":n, "raw":sum(a==b for a,b in zip(q.body(s,n),t.body(f,n))),
                      "fields":len(within(text,s,n))})
    assert {k: total[k] for k in ("bytes", "fields",)} == dict(bytes=1429, fields=60)
    print("promotable",total)
    sys.exit(0)


def check_location(image, a, b):
    x, y = (raw(e, ".data.rel.ro", v, 24) for e, v in ((image, a), (t, b)))
    assert (src if image is q else fallback)[a] == records[b]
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
    image, loads = (small, small_refs) if b in extras else (q, qr)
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
                     opt_level=0 if image is small else 3, source_loads=loads[a], loads=tr[b], paired_edges=edges,
                     prior_bytes=prior[b][2], relocations=relocations))
print("data", len(rows), len(blob), sha256(blob).hexdigest())
doc = dict(target_sha256=u.SHA256, probe_sha256=sha256(blob).hexdigest(),
           image_sha256=sha256(q.data).hexdigest(), extra_sha256=sha256(small.data).hexdigest(), records=rows)
files = {"probe.bin": blob, "records.json": (json.dumps(doc, separators=(",", ":"))+"\n").encode()}
for name, content in files.items():
    if write:
        (here/name).write_bytes(content)
    assert (here/name).read_bytes() == content
    print(name, len(content), sha256(content).hexdigest())


def shards():
    # Use the existing Location registration routine in an isolated directory.
    # Only metadata and shard assignment change for the linked alloy-trie source.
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
        name = f"research/data-windows/dep-{dep}-foundation-alloy-trie-locations.json"
        item.update(id="node115-alloy-trie-location-%x" % item["address"],
                    component="foundation", dependency=dep,
                    source_kind=f"rustc 1.95.0 alloy-trie 0.9.5 Location opt-level {row['opt_level']}, name addend from #115",
                    boundary_basis="24-byte Location with one RELATIVE path slot, matching length, line, column and decoded LEAs in both images")
        groups.setdefault(name, dict(schema_version=1, windows=[], data_windows=[]))["data_windows"].append(item)
    for name in sorted(groups):
        shard = groups[name]
        if write:
            (root/name).write_text(json.dumps(shard, separators=(",", ":"))+"\n", encoding="utf-8")
        assert bp.load_registry(root, name) == shard
        if name not in index["shards"]:
            index["shards"].append(name)
        print(name, len(shard["data_windows"]))
    reg = root/"research/data-windows.json"
    if write:
        reg.write_text(json.dumps(index, indent=2)+"\n", encoding="utf-8")
    assert index == json.loads(reg.read_bytes(), object_pairs_hook=bp.unique_object)


shards()
