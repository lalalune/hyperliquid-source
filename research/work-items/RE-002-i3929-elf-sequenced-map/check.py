"""Compare the sequenced-map diagnostics across JSON and MessagePack on #115."""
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
expected = b"a sequenced map"
header = struct.pack("<QQQQ", 0, 0, 1, 0)
root = Path(sys.argv[1])
index = defaultdict(list)
objects = []
for path in sorted(root.glob("out/release/deps/node_artifacts_bin-*.rcgu.o")):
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
              sha256(src).hexdigest(), sha256(dst).hexdigest(), eq, len(fields), ",".join(map(str, fields)) or "-")
        code[f] = cause, eq, len(fields)


def ident(o):
    if o not in ids:
        ids[o] = len(ids)
        print("O", ids[o], o.name)
    return ids[o]


prior, records = {}, {}
with lzma.open(audit, "rt") as rows:
    for row in rows:
        va, size, kind, compared, owner = row.split("\t")
        a = int(va, 16)
        prior[a] = int(compared)
        if (size, kind) != ("32", "Rust vtable") or raw(".data.rel.ro", a, 32) != header:
            continue
        method = dynamic.get(a+24, (None, None))[1]
        if method in t.fdes and len(body(method)) == 25 and body(method)[11:14] == b"\x48\x8d\x35":
            ptr = pc(method, 14)
            if raw(".rodata", ptr, len(expected)) == expected:
                records[a] = method
assert len(records) == 160
# A pooled string can occupy a nonzero subrange of a data section.
pool = defaultdict(list)
for o in objects:
    for pos, typ, s, x, n in o.syms:
        if typ == 1 and s and n and o.text(pos):
            pool[o.text(pos)].append((o, s, x, n))


def data_ref(o, s, k):
    r, i, add = o.relocations(s)[k]
    assert (r, add) == (2, -4)
    _, _, d, x, n = o.syms[i]
    if d:
        return o.section(d)[x:x+n] if n else o.section(d)[x:]
    (q, d, x, n), = pool[o.symbol(i)]
    return q.section(d)[x:x+n]


def candidates():
    for o in objects:
        for names, s, x, n in o.functions():
            if x or n != len(o.section(s)) or "SeqVisitor" not in names[0]:
                continue
            rs = o.relocations(s)
            if len(rs) != 5:
                continue
            k = min(rs)
            if sorted((j-k, r, a) for j, (r, _, a) in rs.items()) != [
                    (0, 2, -4), (22, 9, -4), (44, 2, -4), (56, 2, -4), (66, 4, -4)]:
                continue
            q, d = resolve(o, rs[k][1])
            if q.section(d) != header:
                continue
            assert sorted(q.relocations(d)) == [24]
            r, i, add = q.relocations(d)[24]
            assert (r, add) == (1, 0)
            m, h = resolve(q, i)
            assert "indexmap3map9serde_seq" in names[0]
            assert "Expected" in m.section_name(h) and "SeqVisitor" in m.section_name(h)
            assert len(m.section(h)) == 25 and sorted(m.relocations(h)) == [14]
            assert data_ref(m, h, 14) == expected
            assert m.section(h)[18:] == b"\xba"+struct.pack("<I", len(expected))+b"\xff\xe0"
            for delta, text in ((22, "Unexpected"), (44, "Expected"), (66, "6custom")):
                assert text in o.symbol(rs[k+delta][1])
            assert "rmp_serde" in o.symbol(rs[k+66][1])
            yield (n, k), (o, s, q, d, m, h, names[0])


def helper(o, s, k, addr):
    ref = resolve(o, o.relocations(s)[k][1])
    assert ref and same(*ref, addr)
    if addr not in code:
        check_code(addr, *ref)
        print("H", hex(addr), ident(ref[0]), ref[1], o.symbol(o.relocations(s)[k][1]))


def verify(a, f, k, row):
    o, s, q, d, m, h, name = row
    if (o, s) not in templates:
        templates[o, s] = len(templates)
        print("S", templates[o, s], ident(o), s, k, ident(q), d, ident(m), h, name)
    assert pc(f, k) == a
    check_table(a, q, d, m, h)
    check_code(f, o, s)
    check_links(f, k, o, s)


def check_table(a, q, d, m, h):
    method = records[a]
    assert method != 0x38db600 and not same(m, h, 0x38db600)
    # Tuple expectation has a different length immediate. Also test shifted text.
    literal = data_ref(m, h, 14)
    ptr = pc(method, 14)
    assert literal == raw(".rodata", ptr, len(literal)) != raw(".rodata", ptr+1, len(literal))
    if a not in data:
        check_data(a, q, d, 24, method)
        print("M", hex(a), hex(method), hex(ptr))
    if method not in code:
        check_code(method, m, h)


def check_links(f, k, o, s):
    a = pc(f, k)
    slot = pc(f, k+22)
    kind, unexpected = dynamic[slot]
    assert slot == 0x64dfed0 and kind == 8
    display, fmt, custom = [pc(f, k+offset) for offset in (44, 56, 66)]
    helper(o, s, k+22, unexpected)
    helper(o, s, k+44, display)
    helper(o, s, k+66, custom)
    msg = data_ref(o, s, k+56)
    assert len(msg) == 30 and msg == raw(".rodata", fmt, len(msg)) != raw(".rodata", fmt+1, len(msg))
    links[slot, unexpected, display, fmt, custom, msg] += 1
    print("C", hex(f), templates[o, s], hex(a), hex(display), hex(custom))


covered = {a for a in records if prior[a]}
data, code, ids, templates = {}, {}, {}, {}
links = Counter()
sources = defaultdict(list)
for key, row in candidates():
    sources[key].append(row)
callers = set()
refs = list(references())
for a, f, ip, k in refs:
    for row in sources[len(body(f)), k]:
        if same(*row[:2], f):
            assert f not in callers
            verify(a, f, k, row)
            callers.add(f)
            break
for (slot, unexpected, display, fmt, custom, msg), n in sorted(links.items()):
    print("L", *map(hex, (slot, unexpected, display, fmt, custom)), msg.hex(), n)
assert len(callers) == sum(links.values()) == 859 and len(refs) == 923
assert len(templates) == 16 and data.keys() < covered
assert len(code) == 869 and len(data) == 96
assert sum(x[2] for x in code.values()) == 4338
print("RMP", len(callers), len(data), len(templates))
# The JSON model uses the same IndexMap visitor. Require the actual
# deserialize_seq operand pair to resolve both the table and its consumer.
json_sources = []
for o in objects:
    for names, s, x, n in o.functions():
        if x or "15deserialize_seq" not in names[0] or "9serde_seq10SeqVisitor" not in names[0]:
            continue
        rs = o.relocations(s)
        for k, (r, i, add) in sorted(rs.items()):
            if (r, add) != (2, -4) or not resolve(o, i):
                continue
            q, d = resolve(o, i)
            if q.section(d) != header:
                continue
            assert sorted(q.relocations(d)) == [24]
            kind, sym, delta = q.relocations(d)[24]
            assert (kind, delta) == (1, 0)
            m, h = resolve(q, sym)
            assert "Expected" in m.section_name(h) and "SeqVisitor" in m.section_name(h)
            assert len(m.section(h)) == 25 and sorted(m.relocations(h)) == [14]
            assert data_ref(m, h, 14) == expected
            kind, sym, delta = rs[k+13]
            assert (kind, delta) == (4, -4) and "peek_invalid_type" in o.symbol(sym)
            json_sources.append((o, s, k, q, d, m, h, sym))
(o, s, j, q, d, m, h, sym), = json_sources
print("JSON", ident(o), s, o.section_name(s), len(o.section(s)), j, ident(q), d, ident(m), h)
print("source", o.section(s)[j-3:j+17].hex())
remaining = set(records)-data.keys()
assert len(remaining) == 64
peeks = Counter()
conventions = Counter()
assert len(o.section(s)) == 625
fragment = o.section(s)[j-3:j+17]
assert sorted(i-j for i in o.relocations(s) if j-3 <= i < j+17) == [0, 13]
for a, f, ip, k in refs:
    if a not in remaining:
        continue
    assert f not in callers and pc(f, k) == a
    assert not same(o, s, f)
    check_table(a, q, d, m, h)
    path = list(md.disasm_lite(body(f)[k-3:k+17], ip))
    assert [(op, args.split(",")[0]) for _, _, op, args in path[:3]] == [
        ("lea", "rdx"), ("lea", "rsi"), ("mov", "rdi")]
    assert len(path) == 4 and path[3][2] == "call"
    dst = body(f)[k-3:k+17]
    assert len(dst) == 20
    differences = tuple(i for i in list(range(3))+list(range(7, 16)) if fragment[i] != dst[i])
    assert set(differences) <= {11, 14}
    assert dst[11] in (7, 15) and dst[14] in (0xe7, 0xf7)
    conventions[differences] += 1
    peek = pc(f, k+13)
    assert int(path[3][3], 16) == peek
    helper(o, s, j+13, peek)
    peeks[peek] += 1
    print("J", hex(a), hex(f), hex(t.fdes[f]["end"]), hex(t.fdes[f]["fde"]), k,
          body(f)[k-3:k+17].hex(), hex(peek))
    callers.add(f)
print("JSON fragment differences outside PC32 and PLT32", conventions)
assert conventions == {(): 47, (11,): 13, (14,): 2, (11, 14): 2}
assert peeks == {0x1d76fd0: 32, 0x3ef2ab0: 32}
assert len(callers) == len(refs) and data.keys() == records.keys()
assert len(records.keys()-covered) == 51
assert len(code) == 871 and all(x[0] == "equal" for x in code.values())
print("code", len(code), sum(len(body(f)) for f in code), sum(x[1] for x in code.values()),
      sum(x[2] for x in code.values()), Counter(x[0] for x in code.values()))
print("tables", bp.summarize(list(data.values())))
print("previously unmeasured", bp.summarize([row for a, row in data.items() if a not in covered]))
