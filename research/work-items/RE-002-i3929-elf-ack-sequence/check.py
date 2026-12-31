"""Compare #115 sequence diagnostic tables and trace their uses to compiler-matched callees."""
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
from vaults_registry_i3925 import load, upsert_windows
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
expected = b"a sequence"
header = struct.pack("<QQQQ", 0, 0, 1, 0)
root = Path(sys.argv[1])
index = defaultdict(list)
objects = []
for path in sorted(root.glob("out/release/deps/*.rcgu.o")):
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
        if (size, kind, compared) != ("32", "Rust vtable", "0") or raw(".data.rel.ro", a, 32) != header:
            continue
        method = dynamic.get(a+24, (None, None))[1]
        if method in t.fdes and len(body(method)) == 25 and body(method)[11:14] == b"\x48\x8d\x35":
            ptr = pc(method, 14)
            if body(method)[18:] == b"\xba"+struct.pack("<I", len(expected))+b"\xff\xe0" and raw(".rodata", ptr, len(expected)) == expected:
                records[a] = method
assert len(records) == 131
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


def follow(items, ip):
    reg = items[ip][2].split(",")[0]
    assert reg in ("rdx", "rcx")
    ip += items[ip][0]
    path = []
    for _ in range(24):
        n, op, args = items[ip]
        path.append(ip)
        if op == "call":
            assert args.startswith("0x")
            return reg, int(args, 16), path
        if op == "jmp":
            ip = int(args, 16)
            continue
        # Limit the allowed destinations to registers other than the table pointer.
        assert op in ("mov", "lea")
        assert args.split(",")[0] in ("rbx", "rdi", "rsi", "rax") or (
            reg == "rcx" and args.split(",")[0] == "rdx")
        ip += n
    raise AssertionError("no consumer")


data, code, locations = {}, {}, {}
reader = 0x1595f40
matches = [(q, s) for q in objects for names, s, x, n in q.functions()
           if not x and n == len(body(reader)) and "deserialize_seq" in names[0] and same(q, s, reader)]
(o, sec), = matches
check_code(reader, o, sec)
print("reader", o.name, sec, o.section_name(sec))
fields = o.relocations(sec)
assert len(fields) == 23
for alt in (0x1595740, 0x3fc5d50):
    assert len(body(alt)) == len(body(reader)) and not same(o, sec, alt)
    diffs = [(j, x, y) for j, (x, y) in enumerate(zip(o.section(sec), body(alt)))
             if x != y and all(j-i not in fields for i in range(4))]
    print("other", hex(alt), diffs)
    assert [j for j, x, y in diffs] == [381, 451]
assert body(reader)[448:452] == bytes.fromhex("4983c728")

for k, (kind, sym, add) in sorted(fields.items()):
    assert add == -4
    ptr = pc(reader, k)
    target = ptr
    if kind == 9:
        typ, target = dynamic[ptr]
        assert typ == 8 and target in t.fdes
    ref = resolve(o, sym)
    status = "external"
    if kind == 2:
        if k == 530:
            assert ptr == 0x63ff480
            q, d = ref
            status = "table"
        else:
            line, col = location(*ref, ptr)
            assert (line, col) == ((570, 9) if k == 569 else (1750, 17))
            status = str(locations[ptr])
    elif ref:
        status = "match" if same(*ref, target) else "different"
        if status == "match" and target not in code:
            check_code(target, *ref)
    print("edge", k, kind, hex(ptr), hex(target), status, o.symbol(sym))
assert pc(reader, 195) == 0x151b190 and pc(reader, 643) == pc(reader, 658) == 0x15892f0
assert code[reader][0] == "equal" and {0x151b190, 0x15892f0, 0x15763b0} <= code.keys()
assert "BugAlertAck" in o.symbol(fields[643][1])
assert q.section(d) == header and sorted(q.relocations(d)) == [24]
kind, symbol, add = q.relocations(d)[24]
assert (kind, add) == (1, 0)
m, h = resolve(q, symbol)
assert "Expected" in m.section_name(h) and sorted(m.relocations(h)) == [14]
assert data_ref(m, h, 14) == expected
print("template", q.name, d, m.name, h, m.section_name(h))
assert not same(m, h, 0x1529c20)
for a, f in sorted(records.items()):
    if f not in code:
        check_code(f, m, h)
        text = pc(f, 14)
        assert raw(".rodata", text, len(expected)) == expected != raw(".rodata", text+1, len(expected))
        print("text", hex(f), hex(text))
    check_data(a, q, d, 24, f)

# The outer sequence is generic. Follow the visitor to the two key names.
visitor = 0x151b190
v, b = resolve(o, fields[195][1])
assert data_ref(v, b, 184) == raw(".rodata", pc(visitor, 184), 11) == b"BugAlertAck"
va = pc(visitor, 191)
assert va == 0x63fc198
typ, i, add = v.relocations(b)[191]
assert (typ, add) == (2, -4)
(z, secnames, baseoff, length), = pool[v.symbol(i)]
assert baseoff == 0 and length == 32
names = z.section(secnames)
assert len(names) == 32 and sorted(z.relocations(secnames)) == [0, 16]
rels = []
for j, key in ((0, b"code_location"), (16, b"last_seen_before")):
    r, i, add = z.relocations(secnames)[j]
    assert (r, add) == (1, 0)
    _, _, ds, x, n = z.syms[i]
    addr = dynamic[va+j][1]
    assert n == struct.unpack_from("<Q", names, j+8)[0]
    assert z.section(ds)[x:x+n] == key == raw(".rodata", addr, n) != raw(".rodata", addr+1, n)
    rels.append(dict(offset=j, kind=8, addend=addr))
    print("key", hex(va+j), hex(addr), key)
slots = {va+j: dynamic[va+j] for j in range(32) if va+j in dynamic}
key_report = bp.compare_data(names, raw(".data.rel.ro", va, 32), rels, slots, va)
assert key_report["raw_equal"] and key_report["relocation_qualified"]
assert prior[va] == 0
for bad in (rels[:1], [dict(rels[0], addend=rels[1]["addend"]), dict(rels[1], addend=rels[0]["addend"])]):
    try:
        bp.compare_data(names, raw(".data.rel.ro", va, 32), bad, slots, va)
    except ValueError:
        continue
    raise AssertionError("incorrect key slot accepted")
print("fields", hex(va), names.hex(), prior.get(va), key_report["relocation_bytes"])
for j in (140, 196, 468):
    dest = pc(visitor, j)
    ref = resolve(v, v.relocations(b)[j][1])
    assert same(*ref, dest) == (j != 196)
    print("child", j, hex(dest), len(ref[0].section(ref[1])), len(body(dest)), same(*ref, dest))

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
assert reached == records.keys() and len(users) == 138

base = Path("research/work-items/RE-002-node115-rmp-serde-json-monomorph-census")
archive = (base/"bodies.bin").read_bytes()
census = (base/"census.json").read_bytes()
assert sha256(archive).hexdigest() == "b3a97a0f77a8103d15e5209fb5cf58b43e99dd4f6e7b1493bf7c5cdc12d3fd67"
assert sha256(census).hexdigest() == "07022372d7230b3b163819fb3386bcd938472b14fb7915394865b8b848f5a987"
wave = {r["start"]: r for r in json.loads(census)["windows"]}
counts = Counter()
for f, regs in sorted(calls.items()):
    assert f in wave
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
    role = next(role for role in ("peek_invalid_type", "ContentDeserializer") if role in name)
    assert set(regs) == ({"rcx"} if n == 154 else {"rdx"})
    print("wave13", hex(f), hex(f+n), hex(t.fdes[f]["fde"]), name, sha256(src).hexdigest(),
          sha256(body(f)).hexdigest(), len(regs), sum(x == y for x, y in zip(src, body(f))), len(masks))
    counts[role] += len(regs)

print("calls", len(users), len(reached), len(calls), step_counts, counts)
assert counts == {"peek_invalid_type": 119, "ContentDeserializer": 19}
assert len(calls) == 9 and step_counts == {0: 138}
assert len(data) == 133 and sum(prior[a] for a in data) == 24
print("data", bp.summarize(list(data.values())))
windows = [(reader, (o, sec), "deserialize_seq with 40-byte BugAlertAck elements")]
records, blob = [], b""
for f, (o, s), label in windows:
    src = o.section(s)
    rels = [dict(offset=k, width=4, kind=r, addend=add, destination=hex(pc(f, k)), symbol=o.symbol(i))
            for k, (r, i, add) in sorted(o.relocations(s).items())]
    record = dict(start=f, end=f+len(src), fde=t.fdes[f]["fde"], label=label, source_offset=len(blob),
                  target_body_sha256=sha256(body(f)).hexdigest(), source_body_sha256=sha256(src).hexdigest(),
                  symbol=o.section_name(s), object=o.name, section=s, relocations=rels, raw_equal=code[f][1])
    assert bp.compare(src, body(f), rels)["relocation_qualified"]
    records.append(record)
    blob += src
print("windows", len(blob), sum(w["raw_equal"] for w in records), sum(len(w["relocations"]) for w in records))
base_dir = Path(__file__).resolve().parent.relative_to(Path.cwd())
doc, binary = base_dir/"records.json", base_dir/"body.bin"
encoded = (json.dumps(dict(target_sha256=u.SHA256, records=records), indent=2, sort_keys=True)+"\n").encode()
mode = sys.argv[2]
assert mode in ("--record", "--register", "--check", "--compare")
if mode == "--record":
    doc.write_bytes(encoded)
    binary.write_bytes(blob)
    sys.exit()
assert encoded == doc.read_bytes() and blob == binary.read_bytes()
if mode == "--compare":
    sys.exit()
entries = []
for i, row in enumerate(records):
    f = row["start"]
    entries.append(dict(
        id=f"node115-ack-sequence-{f:x}", target="node115", component="foundation",
        dependency="vendored-crates", start=f, end=row["end"], label=f"serde_json {row['label']} ({f:#x})",
        source_kind="Rust 1.95.0 ThinLTO RE-010 probe, serde_json 1.0.152, second feature",
        target_body_sha256=row["target_body_sha256"], evidence=str(doc),
        source=dict(path=str(binary), encoding="binary", offset=row["source_offset"], length=row["end"]-f,
                    body_sha256=row["source_body_sha256"]),
        boundary_basis="Complete 0x1595f40 FDE, VecVisitor and two stride controls, 0x63ff480 Expected table",
        relocations=dict(path=str(doc), pointer=["records", i, "relocations"])))
reg = load()
pins = {str(doc): sha256(encoded).hexdigest(), str(binary): sha256(blob).hexdigest()}
for entry in entries:
    hits = [w for w in reg["windows"] if w["target"] == "node115"
            and w["start"] < entry["end"] and w["end"] > entry["start"]]
    assert hits == [entry] or (not hits and mode == "--register"), hits
if mode == "--register":
    upsert_windows(entries, shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
