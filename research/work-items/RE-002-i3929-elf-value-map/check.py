"""Compare separate and inlined Value error paths and their map tables."""
from collections import defaultdict
import json
from hashlib import sha256
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as u
from vaults_registry_i3925 import load, upsert_windows

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("Linux AMD64 node #115", u.SHA256)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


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


sec = t.secs[".rela.dyn"]
dynamic = {}
for address, info, add in struct.iter_unpack("<QQq", raw(".rela.dyn", sec["address"], sec["size"])):
    assert address not in dynamic
    dynamic[address] = (info, add)
expected = b"a map or a sequence of tuples"
header = struct.pack("<QQQQ", 0, 0, 1, 0)
root = Path(sys.argv[1])
index = defaultdict(list)


def read_objects(root):
    objects = []
    for path in sorted(root.glob("release/deps/node_artifacts_bin-*.rcgu.o")):
        if "no-opt" in path.name:
            continue
        obj = u.Object(path.read_bytes())
        obj.group = path.relative_to(root).parts[0]
        obj.name = obj.group + "/" + path.name
        objects.append(obj)
        for pos, typ, s, x, n in obj.syms:
            if typ in (1, 2) and s and n and x == 0 and n == len(obj.section(s)):
                index[obj.group, obj.text(pos)].append((obj, s))
    return objects


objects = read_objects(root)


def pc(f, k):
    return f+k+4+struct.unpack_from("<i", body(f), k)[0]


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


def function(ref, va):
    o, s = ref
    check_code(va, o, s)
    print("source", hex(va), o.name, s, o.section_name(s))


def select(f, needle):
    (pair,) = [(o, s) for o in objects for names, s, off, size in o.functions()
               if not off and needle in names[0] and size == len(body(f)) and same(o, s, f)]
    return pair


def slot(f, j):
    a = pc(f, j)
    info, dest = dynamic[a]
    assert info == 8
    print("slot", hex(f), j, hex(a), hex(dest))
    return dest


def edge(ref, f, j, r):
    o, s = ref
    kind, i, add = o.relocations(s)[j]
    assert (kind, add) == (r, -4)
    print("edge", hex(f), j, hex(pc(f, j)), o.symbol(i))
    return resolve(o, i)


def switch(base, reader, field, addr):
    q, d = edge(base, reader, field, 2)
    v = pc(reader, field)
    assert v == addr and q.section(d) == bytes(24)
    assert sorted(q.relocations(d)) == list(range(0, 24, 4))
    boundaries = {ip for ip, *_ in md.disasm_lite(body(reader), reader)}
    for k, rel in q.relocations(d).items():
        section, add = q.place(rel)
        assert (q, section) == base
        dest = reader+add-k
        assert dest in boundaries
        assert dest == v+struct.unpack("<i", raw(".rodata", v+k, 4))[0]
        print("switch", k, add, hex(dest))


def diagnostic(table, a, fmt):
    o, s = table
    assert o.section(s) == header and sorted(o.relocations(s)) == [24]
    kind, i, add = o.relocations(s)[24]
    assert (kind, add) == (1, 0)
    method = resolve(o, i)
    target = dynamic[a+24][1]
    assert target == fmt and "Expected" in method[0].section_name(method[1])
    function(method, target)
    l, b = edge(method, target, 14, 2)
    assert l.section(b) == expected == raw(".rodata", pc(target, 14), len(expected))
    assert expected != raw(".rodata", pc(target, 14)+1, len(expected))
    slots = {a+j: dynamic[a+j] for j in range(32) if a+j in dynamic}
    rel = dict(offset=24, kind=8, addend=target)
    dst = raw(".data.rel.ro", a, 32)
    report = bp.compare_data(o.section(s), dst, [rel], slots, a)
    assert report["raw_equal"] and report["relocation_qualified"]
    assert not bp.compare_data(header, dst[:16]+bytes(16), [rel], slots, a)["raw_equal"]
    for bad, rs in ((dst[:-1], [rel]), (dst, []), (dst, [dict(rel, addend=target+1)])):
        try:
            bp.compare_data(header, bad, rs, slots, a)
        except ValueError:
            continue
        raise AssertionError("accepted corrupt table")
    print("table", hex(a), o.name, s, dst.hex(), report)


code = {}
reader, string = 0x1506ba0, 0x14fd500
base = select(reader, "L1Map")
child = edge(base, reader, 129, 4)
assert pc(reader, 129) == string and "visit_string" in child[0].section_name(child[1])
function(base, reader)
function(child, string)
for j, label in ((66, "visit_array"), (76, "deserialize_any")):
    pair = edge(base, reader, j, 4)
    assert label in pair[0].section_name(pair[1])
    function(pair, pc(reader, j))

# RELA PC32 in the switch array computes function + addend - field address.
switch(base, reader, 45, 0x4656ec)
a = 0x63fbd20
table = edge(base, reader, 192, 2)
assert table == edge(child, string, 41, 2)
assert pc(reader, 192) == pc(string, 41) == a
for pair, f, j in ((base, reader, 208), (child, string, 57)):
    assert slot(f, j) == 0x5c54bd0
    target = edge(pair, f, j, 9)
    assert "invalid_type" in target[0].section_name(target[1])
    function(target, slot(f, j))
for j in (93, 125):
    assert slot(string, j) == 0x635de30 and edge(child, string, j, 9) is None
    assert child[0].symbol(child[0].relocations(child[1])[j][1]) == "_rjem_sdallocx"
assert pc(string, 133) == 0x63f0a50 and edge(child, string, 133, 4) is None
assert child[0].symbol(child[0].relocations(child[1])[133][1]) == "_Unwind_Resume"

diagnostic(table, a, 0x15009e0)
print("code", len(code), sum(len(body(f)) for f in code), sum(x[1] for x in code.values()),
      sum(x[2] for x in code.values()))

# Change only the inlining hint, then ask for the second full FDE.
inline = 0x4dab700
assert not same(*base, inline)
index.clear()
objects = read_objects(root/"inline/out")
candidate = select(inline, "L1Map")
assert not same(*candidate, reader)
function(candidate, inline)
switch(candidate, inline, 50, 0x91539c)
a = 0x64b1e10
table = edge(candidate, inline, 93, 2)
assert table == edge(candidate, inline, 265, 2)
assert pc(inline, 93) == pc(inline, 265) == a
diagnostic(table, a, 0x5941c70)
for j in (109, 281):
    assert slot(inline, j) == 0x5c54bd0
    pair = edge(candidate, inline, j, 9)
    assert "invalid_type" in pair[0].section_name(pair[1]) and same(*pair, 0x5c54bd0)
for j in (135, 315):
    assert slot(inline, j) == 0x635de30 and edge(candidate, inline, j, 9) is None
    assert candidate[0].symbol(candidate[0].relocations(candidate[1])[j][1]) == "_rjem_sdallocx"
assert pc(inline, 323) == 0x63f0a50 and edge(candidate, inline, 323, 4) is None
assert candidate[0].symbol(candidate[0].relocations(candidate[1])[323][1]) == "_Unwind_Resume"
for j, label in ((145, "deserialize_any"), (159, "visit_array")):
    obj, sec = edge(candidate, inline, j, 4)
    dest = pc(inline, j)
    assert label in obj.section_name(sec) and not same(obj, sec, dest)
    print("miss", hex(dest), len(body(dest)), len(obj.section(sec)), obj.section_name(sec))
print("inline stats", code[inline])


# In six CGUs the unwind blocks materialize the map's stack address again.
# Verify the reader and both children in one object set.
index.clear()
objects = read_objects(root/"inline/mapped")
six = select(inline, "L1Map")
assert six[0].section(six[1]) == candidate[0].section(candidate[1])
code.clear()
function(six, inline)
switch(six, inline, 50, 0x91539c)
shared = edge(six, inline, 93, 2)
assert shared == edge(six, inline, 265, 2)
diagnostic(shared, a, 0x5941c70)
for k in (109, 281):
    assert same(*edge(six, inline, k, 9), slot(inline, k))
for k, name in ((135, "_rjem_sdallocx"), (315, "_rjem_sdallocx"), (323, "_Unwind_Resume")):
    assert six[0].symbol(six[0].relocations(six[1])[k][1]) == name


def ancillary(ref, va):
    obj, sec = ref
    b = obj.section(sec)
    n = len(b)
    assert n in (16, 24, 32)
    k = 24 if n == 32 else 0
    assert sorted(obj.relocations(sec)) == [k]
    r, i, add = obj.relocations(sec)[k]
    assert (r, add) == (1, 0)
    kind, ptr = dynamic[va+k]
    if k:
        assert ptr == 0x5c4f180 and "Expected" in obj.symbol(i)
        function(resolve(obj, i), ptr)
    else:
        _, _, ps, off, _ = obj.syms[i]
        length = struct.unpack_from("<Q", b, 8)[0]
        text = obj.section(ps)[off:off+length]
        assert ps and text == raw(".rodata", ptr, length) != raw(".rodata", ptr+1, length)
        print("bytes", hex(ptr), text)
    slots = {va+j: dynamic[va+j] for j in range(n) if va+j in dynamic}
    rel = dict(offset=k, kind=kind, addend=ptr)
    result = bp.compare_data(b, raw(".data.rel.ro", va, n), [rel], slots, va)
    assert result["raw_equal"] and result["relocation_qualified"]
    try:
        bp.compare_data(b, b, [dict(rel, addend=ptr+1)], slots, va)
    except ValueError:
        pass
    else:
        raise AssertionError("shifted pointer")
    print("aux", hex(va), b.hex(), k, hex(ptr), sec)


def inspect(pair, f):
    obj, sec = pair
    for j, (r, i, add) in sorted(obj.relocations(sec).items()):
        ref = edge(pair, f, j, r)
        target = slot(f, j) if r == 9 else pc(f, j)
        if r == 2:
            ancillary(ref, target)
        elif ref:
            if same(*ref, target):
                function(ref, target)
            else:
                assert target in (0x59853c0, 0x4e50b60)
                print("unresolved", hex(target), len(body(target)), len(ref[0].section(ref[1])))
        else:
            assert (target, obj.symbol(i)) in ((0x635de30, "_rjem_sdallocx"), (0x63f0a50, "_Unwind_Resume"))


windows = [(inline, six, "Value dispatch in L1Map::deserialize with visit_string inlined")]
for j, label in ((145, "Map::deserialize_any"), (159, "visit_array")):
    ref, f = edge(six, inline, j, 4), pc(inline, j)
    function(ref, f)
    inspect(ref, f)
    windows.append((f, ref, label+" with the L1Map visitor"))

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
        id=f"node115-inline-value-map-{f:x}", target="node115", component="foundation",
        dependency="vendored-crates", start=f, end=row["end"], label=f"serde_json {row['label']} ({f:#x})",
        source_kind="Rust 1.95.0 ThinLTO RE-008 probe, serde_core Visitor::visit_string inline(always), 6 CGUs",
        target_body_sha256=row["target_body_sha256"], evidence=str(doc),
        source=dict(path=str(binary), encoding="binary", offset=row["source_offset"], length=row["end"]-f,
                    body_sha256=row["source_body_sha256"]),
        boundary_basis="Complete FDE in 0x4dab700 Value dispatch tree, verified six-way switch and table operands",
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
