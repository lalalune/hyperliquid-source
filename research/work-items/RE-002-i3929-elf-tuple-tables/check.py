"""Compare #115 tuple diagnostic tables and trace their uses to compiler-matched callees."""
import bisect
import json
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
expected = b"a tuple of size 2"
header = struct.pack("<QQQQ", 0, 0, 1, 0)
root = Path(sys.argv[1])
index = defaultdict(list)
objects = []
for path in sorted(root.glob("out/release/deps/foundation_smallmap_content_w5-*.rcgu.o")):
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
              sha256(src).hexdigest(), sha256(dst).hexdigest(), eq, len(fields), ",".join(map(str, fields)))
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
        if (size, kind, compared) != ("32", "Rust vtable", "0") or raw(".data.rel.ro", a, 32) != header:
            continue
        method = dynamic.get(a+24, (None, None))[1]
        if method in t.fdes and len(body(method)) == 25 and body(method)[11:14] == b"\x48\x8d\x35":
            ptr = pc(method, 14)
            if body(method)[18:] == b"\xba"+struct.pack("<I", len(expected))+b"\xff\xe0" and raw(".rodata", ptr, len(expected)) == expected:
                records[a] = method
assert len(records) == 399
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


def compiler_table():
    for obj in objects:
        for names, section, x, size in obj.functions():
            if x or size != len(obj.section(section)) or "any_inner" not in names[0]:
                continue
            for j, (kind, sym, add) in sorted(obj.relocations(section).items()):
                if (kind, add) != (2, -4):
                    continue
                ref = resolve(obj, sym)
                if not ref:
                    continue
                q, d = ref
                if q.section(d) != header or list(q.relocations(d)) != [24]:
                    continue
                kind, sym, add = q.relocations(d)[24]
                assert (kind, add) == (1, 0)
                m, h = resolve(q, sym)
                if len(m.section(h)) != 25 or list(m.relocations(h)) != [14]:
                    continue
                if data_ref(m, h, 14) != expected:
                    continue
                assert "Expected" in m.section_name(h) and "TupleVisitor" in names[0]
                print("source", obj.name, section, j, names[0], q.name, d, m.name, h, m.section_name(h))
                return q, d, m, h
    raise AssertionError("no compiler table")


def follow(items, ip):
    reg = items[ip][2].split(",")[0]
    assert reg in ("rax", "rdx", "rcx")
    ip += items[ip][0]
    path = []
    for step in range(24):
        n, op, args = items[ip]
        path.append(ip)
        if op == "call":
            assert args.startswith("0x")
            return reg, int(args, 16), path
        if op == "jmp":
            ip = int(args, 16)
            continue
        if reg == "rax":
            if not step:
                assert (op, args) == ("mov", "qword ptr [rsp + 0x10], rax")
            else:
                assert op in ("mov", "lea") and args.split(",")[0] not in ("qword ptr [rsp + 0x10]", "rsp")
        else:
            # No writes to either the argument or a subregister on this path.
            assert op in ("mov", "lea", "xor")
            assert args.split(",")[0] in ("rbx", "rdi", "rsi", "edi", "esi", "r12", "r15",
                                          "r12d", "r13d", "r14d", "r15d") or (
                reg == "rcx" and args.split(",")[0] == "rdx")
        ip += n
    raise AssertionError("no consumer")


data, code = {}, {}
q, d, m, h = compiler_table()
assert not same(m, h, 0x2772ff0)
for a, f in sorted(records.items()):
    if f not in code:
        check_code(f, m, h)
        text = pc(f, 14)
        assert raw(".rodata", text, len(expected)) == data_ref(m, h, 14)
        assert raw(".rodata", text+1, len(expected)) != expected
        print("text", hex(f), hex(text))
    check_data(a, q, d, 24, f)
assert all(row[0] == "equal" for row in code.values()) and len(code) == 5

calls, step_counts = defaultdict(list), Counter()
users, reached = set(), set()
last = None
for a, f, ip, k in references():
    if last != f:
        last = f
        items = {i: (n, op, args) for i, n, op, args in md.disasm_lite(body(f), f)}
    assert pc(f, k) == a
    reg, dest, path = follow(items, ip)
    assert dest in t.fdes and items[path[-1]][0] == 5
    jumps = sum(items[p][1] == "jmp" for p in path)
    step_counts[jumps] += 1
    calls[dest].append(reg)
    users.add(f)
    reached.add(a)
    print("use", hex(a), hex(f), hex(t.fdes[f]["end"]), hex(t.fdes[f]["fde"]),
          hex(ip), k, reg, hex(dest), ",".join(str(p-f) for p in path))
assert reached == records.keys() and len(users) == 644

base = Path("research/work-items/RE-002-node115-rmp-serde-json-monomorph-census")
archive = (base/"bodies.bin").read_bytes()
census = (base/"census.json").read_bytes()
assert sha256(archive).hexdigest() == "b3a97a0f77a8103d15e5209fb5cf58b43e99dd4f6e7b1493bf7c5cdc12d3fd67"
assert sha256(census).hexdigest() == "07022372d7230b3b163819fb3386bcd938472b14fb7915394865b8b848f5a987"
wave = {r["start"]: r for r in json.loads(census)["windows"]}
counts = Counter()
for f, regs in sorted(calls.items()):
    if f not in wave:
        continue
    r = wave[f]
    n, off = r["source_body_len"], r["source_body_offset"]
    src = archive[off:off+n]
    assert r["end"] == f+n == t.fdes[f]["end"] and sha256(src).hexdigest() == r["source_body_sha256"]
    masks = []
    for rel in r["relocations"]:
        assert (rel["width"], rel["addend"]) == (4, -4) and rel["type"] in (2, 4, 9)
        masks.append((rel["offset"], 4))
    assert u.same_code(src, masks, body(f))
    assert not u.same_code(src, masks, bytes([body(f)[0]^1])+body(f)[1:])
    name = r["source_symbol"]
    role = next(role for role in ("invalid_length", "peek_invalid_type", "ContentDeserializer") if role in name)
    assert set(regs) == ({"rcx"} if n in (93, 154) else {"rdx"})
    print("wave13", hex(f), hex(f+n), hex(t.fdes[f]["fde"]), name, sha256(src).hexdigest(),
          sha256(body(f)).hexdigest(), len(regs), sum(x == y for x, y in zip(src, body(f))), len(masks))
    counts[role] += len(regs)

for path in sorted(Path(sys.argv[2]).glob("release/deps/node_artifacts_bin-*.node_artifacts-*.rcgu.o")):
    obj = u.Object(path.read_bytes())
    obj.name = path.name
    objects.append(obj)
pending = calls.keys()-wave.keys()
for o in objects:
    for names, s, x, n in o.functions():
        if x or n != len(o.section(s)):
            continue
        for f in sorted(pending):
            if not same(o, s, f):
                continue
            role = "6custom" if "rmp_serde" in names[0] else "Value"
            assert role in names[0] and set(calls[f]) == ({"rax"} if role == "6custom" else {"rdx"})
            check_code(f, o, s)
            print("helper", hex(f), o.name, s, names[0], len(calls[f]))
            counts[role] += len(calls[f])
            pending.remove(f)
assert not pending and len(code) == 10
print("calls", len(users), len(reached), len(calls), step_counts, counts)
print("data", bp.summarize(list(data.values())))
assert sum(counts.values()) == 1392 and len(calls) == 22
assert counts == {"invalid_length": 930, "peek_invalid_type": 272, "6custom": 173,
                  "ContentDeserializer": 15, "Value": 2}
assert step_counts == {0: 1144, 1: 248}
