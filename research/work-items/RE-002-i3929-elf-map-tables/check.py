"""Verify the map reader -> Expected table -> formatter -> text chain on #115."""
import bisect
from collections import defaultdict, Counter
from hashlib import sha256
import lzma
from pathlib import Path
import struct
import sys

import capstone
import numpy as np

sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("Linux AMD64 node #115", u.SHA256)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
starts = sorted(t.fdes)
audit = Path("research/work-items/RE-002-node115-data-objects/objects.tsv.xz")


def raw(sec, va, n):
    at = t._offset(sec, va)
    assert t._offset(sec, va+n-1) == at+n-1
    return t.data[at:at+n]


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


def references():
    sec = t.secs[".text"]
    candidates = defaultdict(list)
    for p in range(0, sec["size"]-3, 1 << 20):
        n = min(1 << 20, sec["size"]-3-p)
        va = sec["address"]+p
        d = np.ndarray((n,), "<i4", t.data, sec["offset"]+p, (1,))
        points = d+np.arange(va+4, va+4+n)
        for j in np.flatnonzero((points >= min(records)) & (points <= max(records))):
            a = int(points[j])
            if a in records:
                ip = va+int(j)+4
                f = starts[bisect.bisect_right(starts, ip-4)-1]
                candidates[f].append((ip, a))
    for f, items in sorted(candidates.items()):
        code = body(f)
        ins = {i+n: (i, op, args) for i, n, op, args in md.disasm_lite(code, f)}
        for end, a in items:
            if end in ins:
                ip, op, args = ins[end]
                if op == "lea" and "[rip " in args:
                    yield a, f, ip, end-4-f


def same(o, s, f):
    return (f in t.fdes and all(r in (2, 4, 9) for r, _, _ in o.relocations(s).values())
            and u.same_code(o.section(s), [(k, 4) for k in sorted(o.relocations(s))], body(f)))


def resolve(o, i):
    _, _, s, x, _ = o.syms[i]
    if s:
        return (o, s) if x == 0 else None
    refs = index.get((o.group, o.symbol(i)), [])
    if len(refs) == 1:
        return refs[0]
    return None


assert sha256(audit.read_bytes()).hexdigest() == "c54a35311bb02f2216852af463835d4f17c5f443daac8d6954b18e4aa8e0ef8b"
sec = t.secs[".rela.dyn"]
dynamic = {}
for address, info, add in struct.iter_unpack("<QQq", raw(".rela.dyn", sec["address"], sec["size"])):
    assert address not in dynamic
    dynamic[address] = (info, add)
expected = b"a map or a sequence of tuples"
header = struct.pack("<QQQQ", 0, 0, 1, 0)
root = Path(sys.argv[1])
index = defaultdict(list)
objects = []
for path in sorted(root.glob("v*/out/release/deps/json_small_map_w3-*.rcgu.o")):
    if "no-opt" in path.name:
        continue
    obj = u.Object(path.read_bytes())
    obj.group = path.relative_to(root).parts[0]
    obj.name = obj.group + "/" + path.name
    objects.append(obj)
    for pos, typ, s, x, n in obj.syms:
        if typ in (1, 2) and s and n and x == 0 and n == len(obj.section(s)):
            index[obj.group, obj.text(pos)].append((obj, s))


def pc(f, k):
    return f+k+4+struct.unpack_from("<i", body(f), k)[0]


def source_tables():
    for o in objects:
        for names, s, x, n in o.functions():
            if x or len(o.section(s)) != n or not names[0].startswith("m_"):
                continue
            for k, (r, i, add) in sorted(o.relocations(s).items()):
                if (r, add) != (2, -4):
                    continue
                q, d = resolve(o, i)
                if q.section(d) != header or sorted(q.relocations(d)) != [24]:
                    continue
                typ, j, disp = q.relocations(d)[24]
                assert (typ, disp) == (1, 0)
                m, h = resolve(q, j)
                code = m.section(h)
                assert len(code) == 25 and sorted(m.relocations(h)) == [14]
                assert code[18:] == b"\xba"+struct.pack("<I", len(expected))+b"\xff\xe0"
                assert "MapVisitor" in m.section_name(h) and "Expected" in m.section_name(h)
                typ, j, disp = m.relocations(h)[14]
                assert (typ, disp) == (2, -4)
                l, b = resolve(m, j)
                assert l.section(b) == expected
                yield (n, k), (o, s, names[0], q, d, m, h, l, b)


def check_data(a, o, s, j, ptr):
    b = o.section(s)
    got = raw(".data.rel.ro", a, len(b))
    slot = {a+k: dynamic[a+k] for k in range(len(b)) if a+k in dynamic}
    rel = dict(offset=j, kind=8, addend=ptr)
    result = bp.compare_data(b, got, [rel], slot, a)
    assert result["raw_equal"] and result["relocation_qualified"]
    bad = got[:16]+bytes([got[16] ^ 1])+got[17:]
    assert not bp.compare_data(b, bad, [rel], slot, a)["relocation_qualified"]
    for candidate, refs in ((got[:-1], [rel]), (got, []), (got, [dict(rel, addend=ptr+1)])):
        try:
            bp.compare_data(b, candidate, refs, slot, a)
        except ValueError:
            continue
        raise AssertionError("corruption accepted")
    if a not in data:
        print("D", hex(a), b.hex(), j, hex(ptr), prior[a])
        data[a] = result
    assert result == data[a]


def check_code(f, o, s):
    assert same(o, s, f)
    dst, src = body(f), o.section(s)
    fields = sorted(o.relocations(s))
    masks = [(j, 4) for j in fields]
    assert len({i for k in fields for i in range(k, k+4)}) == 4*len(fields)
    assert not u.same_code(src, masks, dst[:-1])
    assert not u.same_code(src, masks, bytes([dst[0]^1])+dst[1:])
    if f not in code:
        operands = set()
        md.detail = True
        for ins in md.disasm(dst, f):
            if ins.disp_size == 4 and "[rip " in ins.op_str:
                operands.add(ins.address-f+ins.disp_offset)
            if ins.imm_size == 4 and (ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL)):
                operands.add(ins.address-f+ins.imm_offset)
        assert set(fields) <= operands
        cause = u.cause(o.frame(s, 0), t.frame(f))
        eq = sum(a == b for a, b in zip(dst, src))
        print("F", hex(f), hex(t.fdes[f]["end"]), hex(t.fdes[f]["fde"]), cause,
              sha256(src).hexdigest(), sha256(dst).hexdigest(), eq, len(fields))
        code[f] = cause, eq, len(fields)


def location(o, s, a):
    b = o.section(s)
    assert len(b) == 24 and sorted(o.relocations(s)) == [0]
    kind, i, add = o.relocations(s)[0]
    _, _, ps, off, _ = o.syms[i]
    assert kind == 1 and ps and off+add >= 0
    zero, n, line, col = struct.unpack("<QQII", b)
    ptr = dynamic[a][1]
    path = o.section(ps)[off+add:off+add+n]
    assert not zero and path == raw(".rodata", ptr, n) != raw(".rodata", ptr+1, n)
    assert path.startswith(b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/")
    check_data(a, o, s, 0, ptr)
    locations[a] = path.decode(), line, col
    return line, col


def check_version(f, o, s, name):
    # Keep the second build independent of the target bytes. Require that
    # changing only the vendor version loses a location even at equal code.
    other, ds = controls[name]
    assert other.section(ds) == o.section(s) and same(other, ds, f)
    coords = []
    for j, (kind, i, add) in other.relocations(ds).items():
        if kind != 2:
            continue
        q, d = resolve(other, i)
        b = q.section(d)
        if len(b) != 24:
            continue
        dest = pc(f, j)
        r, h, x = q.relocations(d)[0]
        _, _, ps, off, _ = q.syms[h]
        n = struct.unpack_from("<Q", b, 8)[0]
        assert ps and r == 1 and add == -4
        assert q.section(ps)[off+x:off+x+n] == raw(".rodata", dynamic[dest][1], n)
        line, col = struct.unpack_from("<II", b, 16)
        coords.append((line, col))
        if line == 597:
            assert dest == 0x64528a0 and b != raw(".data.rel.ro", dest, 24)
            print("N", hex(f), j, ident(other), ds, ident(q), d, b.hex())
        else:
            assert b == raw(".data.rel.ro", dest, 24)
    assert Counter(coords) == Counter({(597, 9): 1, (1434, 17): 2, (1445, 17): 2})


def check_reader(a, f, k, row):
    o, s, name, q, d, m, h, l, b = row
    method = records[a]
    check_version(f, o, s, name)
    check_code(f, o, s)
    check_code(method, m, h)
    assert pc(f, k) == a
    check_data(a, q, d, 24, method)
    literal = pc(method, 14)
    assert raw(".rodata", literal, len(expected)) == l.section(b)
    assert raw(".rodata", literal+1, len(expected)) != expected
    print("T", hex(a), hex(f), k, hex(method), hex(literal), name, ident(o), s,
          ident(q), d, ident(m), h, ident(l), b)
    edges, coords = [], []
    for j, (r, i, add) in sorted(o.relocations(s).items()):
        assert add == -4
        dest = pc(f, j)
        ref = resolve(o, i)
        status = ""
        if r == 2:
            if j == k:
                status = "table"
            elif ref[0].section_name(ref[1]).startswith(".rodata"):
                status = "switch"
            else:
                coords.append(location(*ref, dest))
                status = "location"
        else:
            assert r in (4, 9)
            target = dest
            if r == 9:
                kind, target = dynamic[dest]
                assert kind == 8 and target in t.fdes
                got[dest] = target
            status = "external" if not ref else "match" if same(*ref, target) else "different"
            if j == k+16:
                assert r == 9 and dest == 0x64e0900
                assert status == "match" and target == 0x5c54bd0 and "invalid_type" in o.symbol(i)
                invalid.add(f)
            if status == "external":
                assert o.symbol(i) in ("sdallocx", "_Unwind_Resume")
        counts[status] += 1
        edges.append(f"{j}/{r}/{dest:x}/{status}")
    assert Counter(coords) == Counter({(570, 9): 1, (1434, 17): 2, (1445, 17): 2})
    print("R", hex(f), " ".join(edges))


def ident(o):
    if o not in ids:
        ids[o] = len(ids)
        print("O", ids[o], o.name)
    return ids[o]


controls = {}
sources = defaultdict(list)
for key, row in source_tables():
    if row[0].group == "v154":
        controls[row[2]] = row[:2]
    else:
        assert row[0].group == "v152"
        sources[key].append(row)
assert len(controls) == sum(map(len, sources.values())) == 42
prior, records = {}, {}
with lzma.open(audit, "rt") as rows:
    for row in rows:
        va, size, kind, compared, owner = row.split("\t")
        a = int(va, 16)
        prior[a] = int(compared)
        if (size, kind, compared) != ("32", "Rust vtable", "0") or raw(".data.rel.ro", a, 32) != header:
            continue
        method = dynamic.get(a+24, (None, None))[1]
        if method in t.fdes and len(body(method)) == 25 and body(method)[11:14] == b"\x48\x8d\x35":
            ptr = pc(method, 14)
            if raw(".rodata", ptr, len(expected)) == expected:
                records[a] = method
assert len(records) == 353
data, code, got, locations, ids = {}, {}, {}, {}, {}
invalid, matched = set(), set()
counts = Counter()
refs = list(references())
for a, f, ip, k in refs:
    for row in sources[len(body(f)), k]:
        o, s, name, q, d, m, h, l, b = row
        if same(o, s, f) and same(m, h, records[a]):
            check_reader(a, f, k, row)
            matched.add(a)
            break
for a in sorted(got):
    print("G", hex(a), hex(got[a]))
for a in sorted(locations):
    print("L", hex(a), *locations[a])
assert len(refs) == 2696 and len(matched) == counts["table"] == len(invalid) == 115
assert len(code) == 116 and len(data) == 118 and len(locations) == 3
assert {records[a] for a in matched} == {0x2772ff0}
assert {f for f in code if code[f][0] != "equal"} == {0x2d68120}
assert sum(prior[a] == 0 for a in data) == 117
print("tables", len(records), len(refs), len(matched), "locations", len(locations), "invalid", len(invalid))
print("code", len(code), sum(len(body(f)) for f in code), sum(x[1] for x in code.values()),
      sum(x[2] for x in code.values()), Counter(x[0] for x in code.values()))
print("edges", counts)
print("data", bp.summarize(list(data.values())))
print("new", bp.summarize([row for a, row in data.items() if not prior[a]]))
