"""Compare #115 question cleanup paths and their six RELRO records."""
import json
from collections import defaultdict, Counter
from hashlib import sha256
import lzma
from pathlib import Path
import struct
import sys

import capstone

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
audit = Path("research/work-items/RE-002-node115-data-objects/objects.tsv.xz")


def raw(sec, va, n):
    at = t._offset(sec, va)
    assert t._offset(sec, va+n-1) == at+n-1
    return t.data[at:at+n]


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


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
    bad = got[:8]+bytes([got[8] ^ 1])+got[9:]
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


prior, records = {}, {}
with lzma.open(audit, "rt") as rows:
    for row in rows:
        va, size, kind, compared, owner = row.split("\t")
        a = int(va, 16)
        prior[a] = int(compared)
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
    assert path.startswith(b"/home/ubuntu/hl/code_Mainnet/z_vendor/")
    check_data(a, o, s, 0, ptr)
    locations[a] = path.decode(), line, col
    return line, col


reader = 0x3fc5570
cleanup = 0x3f32140
item = 0x3d94d60
data, code, locations = {}, {}, {}
(o, s), = [(o, s) for o in objects for names, s, x, n in o.functions()
           if not x and n == 946 and "deserialize_seq" in names[0] and same(o, s, reader)]
drop = resolve(o, o.relocations(s)[824][1])
leaf = resolve(o, o.relocations(s)[590][1])
vec = resolve(o, o.relocations(s)[839][1])
assert drop == resolve(o, o.relocations(s)[860][1])
assert leaf == resolve(o, o.relocations(s)[893][1])
for source in (drop, leaf, vec):
    assert "QuestionSpec" in source[0].section_name(source[1])
assert not same(o, s, 0x3fc9530)
assert len(body(0x3fc9530)) == 946
fields = o.relocations(s)
diff = [(j, x, y) for j, (x, y) in enumerate(zip(o.section(s), body(0x3fc9530)))
        if x != y and all(j-i not in fields for i in range(4))]
print("control", hex(0x3fc9530), diff)
assert [j for j, _, _ in diff] == [585, 607, 888, 918] and all((x, y) == (120, 112) for _, x, y in diff)
assert body(reader)[582:586] == bytes.fromhex("4c8d6f78")
assert body(reader)[604:608] == bytes.fromhex("496bf478")


def calls(f, dest, expected_calls):
    found = [(ip, body(f)[ip-f:ip-f+n].hex())
             for ip, n, op, args in md.disasm_lite(body(f), f)
             if op == "call" and args == hex(dest)]
    assert [ip for ip, _ in found] == expected_calls
    print("calls", hex(f), hex(t.fdes[f]["end"]), hex(t.fdes[f]["fde"]), hex(dest),
          [(hex(ip), b) for ip, b in found])


calls(0x3eecf60, reader, [0x3eecfa7])
calls(0x40de060, reader, [0x40deec8])
calls(0x4700820, 0x3f6f340, [0x47008c8])
calls(0x3f6f340, 0x3feea40, [0x3f6f4f0])
calls(0x4700820, item, [0x4700b1d, 0x4700c0c])
calls(0x4700820, 0x47172c0, [0x4700995])
calls(0x4700820, 0x3ecdeb0, [0x47009b8])
visitor, vs = resolve(o, fields[198][1])
for k, (kind, sym, delta) in sorted(visitor.relocations(vs).items()):
    if kind == 4:
        print("visitor PLT32", k, visitor.symbol(sym))
# Follow the value visitor's four length-error paths to a single &str.
msg = b"struct QuestionSpec with 5 elements"
address = 0x647d650
ptr = dynamic[address][1]
assert raw(".rodata", ptr, len(msg)) == msg != raw(".rodata", ptr+1, len(msg))
md.detail = True
uses = [i.address for i in md.disasm(body(0x3feea40), 0x3feea40)
        if i.mnemonic == "lea" and "[rip " in i.op_str and i.address+i.size+i.disp == address]
assert uses == [0x3fef880, 0x3fef922, 0x3fefa72, 0x3fefd87]
# Select by compiler relocations to the exact slice, not by body similarity.
sources = defaultdict(list)
for obj in objects:
    for names, sec, off, n in obj.functions():
        if off or "18deserialize_struct" not in names[0]:
            continue
        for k, (kind, i, delta) in obj.relocations(sec).items():
            if (kind, delta) != (2, -4) or not resolve(obj, i):
                continue
            q, d = resolve(obj, i)
            if q.section(d) != struct.pack("<QQ", 0, len(msg)) or sorted(q.relocations(d)) != [0]:
                continue
            kind, j, delta = q.relocations(d)[0]
            _, _, ds, x, _ = q.syms[j]
            if kind == 1 and ds and q.section(ds)[x+delta:x+delta+len(msg)] == msg:
                sources[obj, sec, q, d].append(k)
((obj, sec, q, d), offsets), = sources.items()
assert len(offsets) == 4
assert not same(obj, sec, 0x3feea40)
print("value", obj.name, sec, len(obj.section(sec)), obj.section_name(sec), sorted(offsets),
      q.name, d, list(map(hex, uses)), hex(ptr), msg)
check_data(address, q, d, 0, ptr)
# Resolve the lazy-binding jump through the ELF's symbol index.
stub = raw(".plt", 0x63f0a50, 6)
assert stub[:2] == bytes.fromhex("ff25")
slot = 0x63f0a56+struct.unpack_from("<i", stub, 2)[0]
section = t.secs[".rela.plt"]
entries = struct.iter_unpack("<QQq", raw(".rela.plt", section["address"], section["size"]))
(info, delta), = [(info, delta) for at, info, delta in entries if at == slot]
assert slot == 0x64ee178 and (info & 0xffffffff, delta) == (7, 0)
symbol = list(t._symtab(".dynsym", ".dynstr"))[info >> 32][0]
assert symbol == "_Unwind_Resume"
print("PLT", stub.hex(), hex(slot), info >> 32, symbol)
windows = [(reader, (o, s), "serde_json deserialize_seq, QuestionSpec 120-byte buckets"),
           (cleanup, drop, "core drop_in_place of the QuestionSpec map result"),
           (item, leaf, "core drop_in_place of QuestionSpec via its sequenced map")]
# Also verify the vector cleanup without registering it again.
# Check every operand against the target instruction and linked destination.
unmatched = {}
edges = Counter()
for f, (obj, sec), label in windows + [(0x3f2e8e0, vec, "vector")]:
    check_code(f, obj, sec)
    print("window", hex(f), obj.name, sec, obj.section_name(sec))
    for k, (kind, sym, add) in sorted(obj.relocations(sec).items()):
        assert add == -4
        addr = pc(f, k)
        dest = addr
        ref = resolve(obj, sym)
        name = obj.symbol(sym)
        if kind == 9:
            form, dest = dynamic[addr]
            assert form == 8 and dest in t.fdes
        print("edge", hex(f), k, kind, hex(addr), hex(dest), name)
        edges[f, dest] += 1
        if kind == 2 and addr == 0x647e478:
            assert (f, k) == (reader, 687)
            q, d = ref
            assert q.section(d) == header and sorted(q.relocations(d)) == [24]
            r, i, delta = q.relocations(d)[24]
            assert (r, delta) == (1, 0)
            m, h = resolve(q, i)
            method = dynamic[addr+24][1]
            assert method == 0x46dd930 and "Expected" in m.section_name(h)
            assert sorted(m.relocations(h)) == [14] and data_ref(m, h, 14) == expected
            assert pc(method, 14) == 0x7de6ec
            assert raw(".rodata", 0x7de6ec, len(expected)) == expected
            check_data(addr, q, d, 24, method)
            check_code(method, m, h)
        elif kind == 2:
            location(*ref, addr)
        elif name == "_rjem_sdallocx":
            assert (kind, addr, dest) == (9, 0x64df4a0, 0x635de30)
        elif name == "_Unwind_Resume":
            assert (kind, addr) == (4, 0x63f0a50)
        elif same(*ref, dest):
            check_code(dest, *ref)
        else:
            assert dest in t.fdes
            unmatched[dest] = len(body(dest)), len(ref[0].section(ref[1]))
for a, (path, line, col) in sorted(locations.items()):
    print("location", hex(a), path, line, col)
assert {a: row[1:] for a, row in locations.items()} == {
    0x647dd08: (570, 9), 0x647de00: (1750, 17), 0x647a820: (2489, 9), 0x647a910: (169, 43)}
for f in (reader, cleanup):
    for dest in (0x647a820, 0x647a910, 0x3f38b20, 0x3f2e8e0):
        assert edges[f, dest] == 1
for f in (reader, cleanup, 0x3f2e8e0):
    assert edges[f, item] == 2
assert edges[item, 0x390d330] == 1 and edges[item, 0x392f8e0] == 2
assert edges[reader, cleanup] == 2
assert unmatched == {0x3ef1a90: (102, 207), 0x4700820: (1082, 2594)}
assert len(data) == 6 and len(code) >= 14
assert all(x[0] == "equal" for x in code.values())
print("mismatches", [(hex(k), *v) for k, v in unmatched.items()])
print("data", bp.summarize(list(data.values())))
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
        id=f"node115-question-seq-{f:x}", target="node115", component="foundation",
        dependency="vendored-crates" if not i else "rust-core", start=f, end=row["end"], label=f"{row['label']} ({f:#x})",
        source_kind="Rust 1.95.0 ThinLTO RE-010 probe, serde_json 1.0.152, second feature, library CGU 4",
        target_body_sha256=row["target_body_sha256"], evidence=str(doc),
        source=dict(path=str(binary), encoding="binary", offset=row["source_offset"], length=row["end"]-f,
                    body_sha256=row["source_body_sha256"]),
        boundary_basis="Complete FDE, sequenced map 0x647e478 and 120-byte bucket cleanup via 0x3d94d60",
        relocations=dict(path=str(doc), pointer=["records", i, "relocations"])))
reg = load()
pins = {str(doc): sha256(encoded).hexdigest(), str(binary): sha256(blob).hexdigest()}
for entry in entries:
    hits = [w for w in reg["windows"] if w["target"] == "node115"
            and w["start"] < entry["end"] and w["end"] > entry["start"]]
    assert hits == [entry] or (not hits and mode == "--register"), hits
if mode == "--register":
    for entry, shard in zip(entries, ("dep-vendored-crates-06", "dep-rust-core-drop-glue", "dep-rust-core-drop-glue"), strict=True):
        upsert_windows([entry], shard=f"research/byte-windows/{shard}.json", evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
