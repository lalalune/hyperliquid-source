"""Compare #115 nonzero price readers, visitors, GOT slots and RELRO objects."""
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
header = struct.pack("<QQQQ", 0, 0, 1, 0)
root = Path(sys.argv[1])
index = defaultdict(list)
objects = []
for path in sorted(root.glob("*/release/deps/*.rcgu.o")):
    if "no-opt" in path.name or "pre-lto" in path.name:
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
    if f in code:
        assert code[f][0] == u.cause(o.frame(s, 0), t.frame(f))
    else:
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


prior = {}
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


data, code, locations = {}, {}, {}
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

# (vtable, a containing caller FDE, call site)
sites = {
    0x269c160: (0x642e398, 0x1d6e080, 0x1d6e0ba),
    0x269c7a0: (0x642e378, 0x1d71700, 0x1d7173a),
    0x269ce60: (0x642e3f8, 0x1d71d60, 0x1d71d9a),
}
sources = []
for o in objects:
    for names, s, x, n in o.functions():
        if "7structs3qty1__" in names[0] and "2Px" in names[0] and "StrRead" in names[0]:
            assert n == len(o.section(s)) == 1598 and not x
            sources.append((o, s))
(source,) = sources


def jump_table(f, o, s):
    # Only test the reader's own dispatch. No .rodata registration.
    addr = pc(f, 229)
    q, d = resolve(o, o.relocations(s)[229][1])
    assert q == o and q.section(d) == bytes(132)
    fields = q.relocations(d)
    assert sorted(fields) == list(range(0, 132, 4))
    starts = {a for a, *_ in md.disasm_lite(body(f), f)}
    placed = bytearray()
    delta = []
    for j, (r, i, add) in sorted(fields.items()):
        assert r == 2 and resolve(q, i) == (o, s)
        off = add-j
        assert f+off in starts
        delta.append(off)
        placed.extend(struct.pack("<i", f+off-addr))
    assert placed == raw(".rodata", addr, 132) != raw(".rodata", addr+4, 132)
    assert len(set(delta)) == 6
    assert [i+91 for i, x in enumerate(delta) if x != delta[1]] == list(b"[fnt{")
    print("switch", hex(f), hex(addr), sha256(placed).hexdigest(), delta)


windows, mismatches, got = [], {}, {}
checked = set()
for f, (table, caller, ip) in sites.items():
    assert (ip, 5, "call", hex(f)) in md.disasm_lite(body(caller), caller)
    print("caller", hex(caller), hex(t.fdes[caller]["end"]), hex(t.fdes[caller]["fde"]),
          hex(ip), body(caller)[ip-caller:ip-caller+5].hex(), hex(f))
    o, s = source
    check_code(f, o, s)
    assert raw(".text", f, len(body(f))) == body(f)
    windows.append((f, (o, s), "JSON nonzero price reader via PxPriv, public wrapper unresolved"))
    assert len(o.relocations(s)) == 42
    assert all(o.section(s)[k:k+4] == bytes(4) for k in o.relocations(s))
    jump_table(f, o, s)
    seq, zero, unsigned, neg = [pc(f, k) for k in (297, 548, 1434, 1471)]
    assert (zero, unsigned, neg) == (0x23bcbf0, 0x23bd330, 0x23bcba0)
    assert pc(f, 766) == pc(f, 1105) == pc(seq, 168) == table
    q, d = resolve(o, o.relocations(s)[766][1])
    assert q.section(d) == header and sorted(q.relocations(d)) == [24]
    kind, i, add = q.relocations(d)[24]
    assert (kind, add) == (1, 0)
    fmt = dynamic[table+24][1]
    check_data(table, q, d, 24, fmt)
    refs = [(f, o, s), (seq, *resolve(o, o.relocations(s)[297][1])),
            (zero, *resolve(o, o.relocations(s)[548][1])),
            (unsigned, *resolve(o, o.relocations(s)[1434][1])),
            (neg, *resolve(o, o.relocations(s)[1471][1])), (fmt, *resolve(q, i))]
    assert fmt == 0x2420690
    assert pc(zero, 13) == pc(unsigned, 13) == 0x64e0a98 and pc(neg, 13) == 0x64e0bc8
    assert all(pc(a, 52) == 0x2e324f0 for a in (zero, neg, unsigned))
    # These two helpers have identical instructions outside relocations.
    # Check the actual signed and unsigned destinations independently.
    assert same(*refs[2][1:], neg)
    assert pc(neg, 25) != pc(zero, 25)
    for k in (297, 548, 766, 1105, 1434, 1471):
        damaged = bytearray(body(f))
        damaged[k] ^= 1
        assert u.same_code(o.section(s), [(j, 4) for j in sorted(o.relocations(s))], damaged)
        assert f+k+4+struct.unpack_from("<i", damaged, k)[0] != pc(f, k)
    print("masked destination changes", hex(f), 6)
    print("path", *map(hex, (f, seq, neg, zero, unsigned, table, fmt)))
    for g, obj, sec in refs:
        check_code(g, obj, sec)
        if g in checked:
            continue
        checked.add(g)
        print("source", hex(g), obj.name, sec, obj.section_name(sec))
        for k, (r, sym, add) in sorted(obj.relocations(sec).items()):
            assert r in (2, 4, 9) and add == -4
            name, ref = obj.symbol(sym), resolve(obj, sym)
            a = dest = pc(g, k)
            if r == 9:
                typ, dest = dynamic[a]
                assert typ == 8 and dest in t.fdes and raw(".got", a, 8) == bytes(8)
                assert got.setdefault(a, dest) == dest
            print("edge", hex(g), k, r, hex(a), hex(dest), name)
            if a == table:
                assert r == 2 and ref == (q, d)
            elif g == f and k == 229:
                assert r == 2
            elif (g, k) in ((fmt, 13), (fmt, 37), (neg, 25), (zero, 25), (unsigned, 25)):
                if g == fmt:
                    want = struct.pack("<QQ", 1, 0) if k == 13 else b"\x0aNonZeroU64\xc0\x0b for PxPriv\0"
                else:
                    tail = b" for PxPriv"
                    if g == neg:
                        tail += b" converting to intermediate u64"
                    tail += b" when visiting " + (b"u64" if g == unsigned else b"i64")
                    want = b"\x0einvalid value "+bytes([192, len(tail)])+tail+b"\0"
                lit = data_ref(obj, sec, k)
                assert lit[:len(want)] == want == raw(".rodata", a, len(want))
                assert raw(".rodata", a+1, len(want)) != want
                print("literal", hex(a), want)
            elif r == 2 and a not in t.fdes:
                assert g == f and location(*ref, a) in ((570, 9), (1434, 17), (1445, 17))
            elif name == "sdallocx":
                assert (r, a, dest) == (9, 0x64df4a0, 0x635de30)
            elif name == "_Unwind_Resume":
                assert (r, a) == (4, 0x63f0a50)
            elif same(*ref, dest):
                check_code(dest, *ref)
            else:
                assert dest in t.fdes
                mismatches[dest] = len(body(dest)), len(ref[0].section(ref[1]))

assert not same(*source, 0x3f0f350)
assert Counter(v[0] for v in code.values()) == {"equal": 22, "padding": 6}
assert mismatches == {0x1d75420: (102, 207), 0x5c56b60: (619, 1069),
                      0x1d77b20: (71, 207), 0x26ae520: (206, 160)}
assert len(got) == 9
assert len(data) == 6 and len(locations) == 3
for a, v in sorted(locations.items()):
    print("location", hex(a), *v)
print("GOT", [(hex(a), hex(d)) for a, d in sorted(got.items())])
print("mismatches", [(hex(k), *v) for k, v in mismatches.items()])
print("unwind", Counter(v[0] for v in code.values()))
print("data", bp.summarize(list(data.values())))
records, blob = [], b""
for f, (o, s), label in windows:
    src = o.section(s)
    rels = [dict(offset=k, width=4, kind=r, addend=add, destination=hex(pc(f, k)), symbol=o.symbol(i))
            for k, (r, i, add) in sorted(o.relocations(s).items())]
    record = dict(start=f, end=f+len(src), fde=t.fdes[f]["fde"], label=label, source_offset=0,
                  target_body_sha256=sha256(body(f)).hexdigest(), source_body_sha256=sha256(src).hexdigest(),
                  symbol=o.section_name(s), object=o.name, section=s, relocations=rels, raw_equal=code[f][1])
    assert bp.compare(src, body(f), rels)["relocation_qualified"]
    records.append(record)
    assert not blob or blob == src
    blob = src
print("windows", sum(w["end"]-w["start"] for w in records), sum(w["raw_equal"] for w in records), sum(len(w["relocations"]) for w in records))
base_dir = Path(__file__).resolve().parent.relative_to(Path.cwd())
doc, binary = base_dir/"records.json", base_dir/"body.bin"
encoded = (json.dumps(dict(target_sha256=u.SHA256, records=records), indent=2)+"\n").encode()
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
        id=f"node115-elf-json-px-{f:x}", target="node115", component="assets", start=f, end=row["end"], label=f"{row['label']} ({f:#x})",
        source_kind="Rust 1.95.0 ThinLTO RE-004 private quantity probe, serde_json 1.0.152, CGU 16",
        target_body_sha256=row["target_body_sha256"], evidence=str(doc),
        source=dict(path=str(binary), encoding="binary", offset=row["source_offset"], length=row["end"]-f,
                    body_sha256=row["source_body_sha256"]),
        boundary_basis="Complete FDE, direct caller, two invalid types and sequence length sharing an Expected vtable",
        relocations=dict(path=str(doc), pointer=["records", i, "relocations"])))
reg = load()
# Independent placed comparisons from earlier packets. Do not use
# their bytes to fill any field in this build.
prior_windows = {w["start"]: w for w in reg["windows"] if w["target"] == "node115"}
for f in sorted(mismatches):
    w = prior_windows[f]
    src = w["source"]
    path = Path(src["path"])
    assert src["encoding"] == "binary" and w["end"] == t.fdes[f]["end"]
    placed = path.read_bytes()
    assert sha256(placed).hexdigest() == reg["evidence_sha256"][str(path)]
    off = src["offset"]
    assert placed[off:off+src["length"]] == body(f)
    assert src["body_sha256"] == sha256(body(f)).hexdigest()
    print("placed", hex(f), path, off, src["length"], src["body_sha256"])
pins = {str(doc): sha256(encoded).hexdigest(), str(binary): sha256(blob).hexdigest()}
for entry in entries:
    hits = [w for w in reg["windows"] if w["target"] == "node115"
            and w["start"] < entry["end"] and w["end"] > entry["start"]]
    assert hits == [entry] or (not hits and mode == "--register"), hits
if mode == "--register":
    upsert_windows(entries, shard="research/byte-windows/fp-assets.json", evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
