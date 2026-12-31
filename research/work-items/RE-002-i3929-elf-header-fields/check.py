"""Static RE-002 #3929. Follow both Vec<Header> visitors to their two field-name arrays."""
from hashlib import sha256
import json
import lzma
from pathlib import Path
import struct
import sys

sys.path.insert(0, "tools")
import unwind_compare_115 as u
from vaults_registry_i3925 import load, upsert_windows

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
mode, out = sys.argv[1:]
assert mode in ("--record", "--register", "--check")
p = Path(__file__).resolve().parent.relative_to(Path.cwd())
blob, doc = p/"bodies.bin", p/"records.json"
t = u.load_target()
print("node #115", u.SHA256)


def sha(b):
    return sha256(b).hexdigest()


def read(section, start, n):
    a = t._offset(section, start)
    return t.data[a:a+n]


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


def changed(b, k):
    return b[:k] + bytes([b[k] ^ 1]) + b[k+1:]


def references(o, s):
    return [(k, kind, o.symbol(i), add) for k, (kind, i, add) in sorted(o.relocations(s).items())]


def objects(case):
    return [u.Object(f.read_bytes()) for f in sorted((Path(out)/case).glob("probe.*headers*.rcgu.o"))]


def visitor(objects):
    result, = [(o, s, names[0]) for o in objects for names, s, x, n in o.functions()
               if "VecVisitor" in names[0] and "visit_seq" in names[0] and n > 400
               and x == 0 and n == len(o.section(s))]
    return result


def resolve(name):
    result, = [(o, s) for o in units for j, (_, ty, s, x, n) in enumerate(o.syms)
               if ty in (1, 2) and s and n and o.symbol(j) == name
               and x == 0 and n == len(o.section(s))]
    return result


def qualifies(o, s, f):
    b = o.section(s)
    fields = [(k, 4) for k, kind, _, add in references(o, s)]
    assert all(kind in (2, 4, 9) and add == -4 for _, kind, _, add in references(o, s))
    return u.same_code(b, fields, body(f))


def destination(f, k, raw):
    return f+k+4+struct.unpack_from("<i", raw, k)[0]


def imports(section):
    names = [r[0] for r in t._symtab(".dynsym", ".dynstr")]
    sec = t.secs[section]
    return {a: (info & 0xffffffff, names[info >> 32], add)
            for a, info, add in struct.iter_unpack("<QQq", read(section, sec["address"], sec["size"]))}


def check_code(raw, f, edges):
    return u.same_code(code, [(k, 4) for k in edges], raw) and all(
        destination(f, k, raw) == dest for k, dest in edges.items())


def table_ok(raw, pointers):
    return raw == table and len(pointers) == 25 and all(
        read(".rodata", a, len(b)) == b for a, b in zip(pointers, strings))


units = objects("lib")
o, s, symbol = visitor(units)
code = o.section(s)
assert len(code) == 619
refs = references(o, s)
names = {k: name for k, _, name, _ in refs}
assert [r[1] for r in refs] == [9, 4, 2, 2, 4, 9, 9, 9, 9, 4, 9, 4, 4, 9]
assert all(add == -4 and code[k:k+4] == bytes(4) for k, _, _, add in refs)
assert names[74] == "memcpy" and names[415] == names[574] == "_rjem_sdallocx"
assert names[582] == names[609] == "_Unwind_Resume"
assert names[503] == names[588] == names[615] and "panic_in_cleanup" in names[503]
assert "deserialize_struct" in names[208] and "has_next_element" in names[142]
assert "grow_one" in names[288] and "drop_in_place" in names[601]
assert "Vec$LT$alloy_consensus..block..header..Header" in names[601]
hosts = [(0x268b200, 0x5eaa4e, 0x642ced8, 0x1dbe700, 0x1e7a3e0, 0x26b57d0),
         (0x38a2da0, 0x7ca625, 0x64867a0, 0x3f4cb30, 0x4056950, 0x38fdd80)]
hits = sorted(a for a, v in t.fdes.items() if v["end"]-a == len(code) and qualifies(o, s, a))
assert hits == [r[0] for r in hosts]
print("compiled", symbol, len(code), sha(code), "complete matches", list(map(hex, hits)))
other, ix, _ = visitor(objects("direct"))
negative = other.section(ix)
assert len(negative) == 618 and all(not qualifies(other, ix, f) for f in hits)
growth, = [(k, kind, add) for k, kind, name, add in references(other, ix) if "grow_one" in name]
assert growth == (291, 4, -4) and negative[290] == 0xe8
assert code[286:288] == b"\xff\x15"
print("direct negative", len(negative), sha(negative), "growth field", growth)
dyn = imports(".rela.dyn")
assert dyn[0x64df508] == (6, "memcpy", 0)
assert t.slots[0x64e6170] == "0x43bc1a0" and t.slots[0x64df4a0] == "0x635de30"
assert t.slots[0x64df4c0] == "0x1680cab"
stub = read(".plt", 0x63f0a50, 6)
assert stub[:2] == b"\xff\x25" and destination(0x63f0a50, 2, stub) == 0x64ee178
assert imports(".rela.plt")[0x64ee178] == (7, "_Unwind_Resume", 0)

label_o, label_s = resolve(names[196])
assert label_o.section(label_s) == b"Header"
data_o, data_s = resolve(names[203])
table = data_o.section(data_s)
assert data_o.section_name(data_s).startswith(".data.rel.ro.") and len(table) == 400
assert sorted(data_o.relocations(data_s)) == list(range(0, 400, 16))
strings = []
for k, (kind, i, add) in sorted(data_o.relocations(data_s).items()):
    _, _, sec, start, size = data_o.syms[i]
    assert kind == 1 and add == 0 and struct.unpack_from("<QQ", table, k) == (0, size)
    b = data_o.section(sec)[start:start+size]
    assert len(b) == size and b.isascii() and b
    strings.append(b)
assert len(set(strings)) == 25 and strings[1:5] == [b"ommersHash", b"sha3Uncles", b"beneficiary", b"miner"]
print("array", len(table), sha(table), table.hex())
audit = {}
with lzma.open("research/work-items/RE-002-node115-data-objects/objects.tsv.xz", "rt") as stream:
    for line in stream:
        a, n, label, eq, *_ = line.split("\t")
        if a in ("642ced8", "64867a0"):
            audit[int(a, 16)] = (n, label, eq)
rows, bases, seen = [], [], set()
for f, label, base, look, decoder, drop in hosts:
    raw = body(f)
    assert not u.differences(o.frame(s, 0), t.frame(f))
    assert read(".rodata", label, 6) == b"Header"
    assert audit[base] == ("400", "string slices", "0")
    assert [k for k in range(400) if base+k in dyn] == list(range(0, 400, 16))
    pointers = []
    for j, b in enumerate(strings):
        addr = base + 16*j
        kind, _, va = dyn[addr]
        assert kind == 8 and t.slots[addr] == hex(va)
        pointers.append(va)
        print("field", hex(addr), hex(va), len(b), b.decode())
    payload = read(".data.rel.ro", base, 400)
    assert table_ok(payload, pointers)
    assert not table_ok(payload[:-16], pointers[:-1])
    assert not table_ok(read(".data.rel.ro", base+16, 400), pointers)
    swapped = pointers.copy()
    swapped[1], swapped[2] = swapped[2], swapped[1]
    assert not table_ok(payload, swapped)
    for j in range(25):
        assert not table_ok(changed(payload, 16*j+8), pointers)
        assert not table_ok(payload, pointers[:j]+[pointers[j]+1]+pointers[j+1:])
    bases.append(pointers)
    print("checked", hex(base), audit[base], "53 array controls rejected")
    edges = {74:0x64df508, 142:look, 196:label, 203:base, 208:decoder, 288:0x64e6170,
             415:0x64df4a0, 503:0x64df4c0, 574:0x64df4a0, 582:0x63f0a50,
             588:0x64df4c0, 601:drop, 609:0x63f0a50, 615:0x64df4c0}
    assert list(edges) == list(names) and check_code(raw, f, edges)
    assert not check_code(raw[:-1], f, edges) and not check_code(changed(raw, 0), f, edges)
    assert not check_code(raw, f, {**edges, 203:hosts[1-len(rows)][2]})
    fields = []
    for k, kind, name, add in refs:
        assert not check_code(changed(raw, k), f, edges)
        fields.append(dict(offset=k, width=4, kind=kind, symbol=name, addend=add,
                           raw=raw[k:k+4].hex(), destination=edges[k]))
        print("edge", hex(f+k), k, kind, raw[k:k+4].hex(), hex(edges[k]), name)
    for k, a in [(142, look), (288, 0x43bc1a0), (601, drop), (208, decoder)]:
        helper, h = resolve(names[k])
        b = helper.section(h)
        if k == 208:
            assert len(b) == 20316 and len(b) != len(body(a))
            print("decoder negative", hex(a), len(body(a)), sha(body(a)), len(b), sha(b))
            continue
        assert qualifies(helper, h, a) and not u.differences(helper.frame(h, 0), t.frame(a))
        if a in seen:
            continue
        seen.add(a)
        print("helper", hex(a), len(b), sha(b), sha(body(a)), sum(x == y for x,y in zip(b,body(a))))
        for off, rk, sym, _ in references(helper, h):
            print("helper field", off, rk, hex(destination(a, off, body(a))), sym)
    eq = sum(x == y for x, y in zip(code, raw))
    print("visitor", hex(f), hex(f+len(raw)), eq, len(code)-4*len(edges), "17 code controls rejected")
    rows.append(dict(start=f, end=f+len(raw), fde=t.fdes[f]["fde"], symbol=symbol,
                     source_offset=0, source_body_sha256=sha(code), target_body_sha256=sha(raw), raw_equal=eq,
                     relocations=fields, table=base, pointers=pointers))
assert set(bases[0]) & set(bases[1]) == {0x4557a0, 0x4591f0}
assert len(seen) == 5
print("summary", len(rows), sum(r["raw_equal"] for r in rows), 2*len(code), "nonfield",
      2*(len(code)-4*len(refs)), "tables", len(bases)*len(table), "pointers", 50)
# The StrRead and SliceRead visitors can have the same body. Bind their
# upstream sequence decoder and invalid-type vtable separately.
caller, cs, cname = next((obj, sec, ns[0]) for obj in units
    for ns, sec, off, n in obj.functions() if n == 684 and off == 0
    and "deserialize_seq" in ns[0] and any(sym == symbol for _, _, sym, _ in references(obj, sec)))
f = 0x1e3bdb0
source, raw = caller.section(cs), body(f)
assert len(source) == len(raw) == 684
assert [a for a, v in t.fdes.items() if v["end"]-a == 684 and qualifies(caller, cs, a)] == [f]
assert not u.differences(caller.frame(cs, 0), t.frame(f))
places = [0x1d75420, 0x268b200, 0x1d77cf0, 0x1daeb80, 0x64df4a0, 0x64df4a0,
          0x2cf8390, 0x64239a0, 0x1d76fd0, 0x64229e8, 0x64df520, 0x6422b68,
          0x64df848, 0x6422b68, 0x64df520, 0x64df4a0, 0x63f0a50, 0x1d9d150,
          0x1d9d150, 0x64df4c0, 0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0]
fields = []
for (k, kind, name, add), dest in zip(references(caller, cs), places, strict=True):
    assert destination(f, k, raw) == dest and destination(f, k, changed(raw, k)) != dest
    assert source[k:k+4] == bytes(4)
    fields.append(dict(offset=k, width=4, kind=kind, symbol=name, addend=add,
                       raw=raw[k:k+4].hex(), destination=dest))
    print("caller field", k, kind, raw[k:k+4].hex(), hex(dest), name)
masks = [(r["offset"], 4) for r in fields]
assert not u.same_code(source, masks, changed(raw, 0))
assert not u.same_code(source, masks, raw[:-1])
assert not qualifies(caller, cs, 0x3fc86d0) and len(body(0x3fc86d0)) == 748
assert caller.symbol(caller.relocations(cs)[195][1]) == symbol
eq = sum(x == y for x,y in zip(source, raw))
print("caller", hex(f), cname, len(raw), sha(raw), sha(source), eq, len(raw)-4*len(fields))
print("caller negative", hex(0x3fc86d0), 748, sha(body(0x3fc86d0)))
rows.append(dict(start=f, end=f+len(raw), fde=t.fdes[f]["fde"], symbol=cname,
                 source_offset=len(code), source_body_sha256=sha(source),
                 target_body_sha256=sha(raw), raw_equal=eq, relocations=fields))
vsection, voff = caller.place(caller.relocations(cs)[441])
vtable = caller.section(vsection)
assert voff == -4 and vtable == struct.pack("<4Q", 0, 0, 1, 0)
(slot, (kind, sym, add)), = caller.relocations(vsection).items()
assert (slot, kind, add) == (24, 1, 0)
method = caller.symbol(sym)
assert "Expected" in method and "fmt" in method
fmt, fs = resolve(method)
(k, (kind, sym, add)), = fmt.relocations(fs).items()
assert (k, kind, add) == (14, 2, -4)
_, _, sec, start, _ = fmt.syms[sym]
literal = fmt.section(sec)[start:start+10]
assert literal == b"a sequence"
for a, vk, base, cb, text, read_loc, de_loc in [
        (f, 441, 0x64239a0, 0x26a13f0, 0x5f3f65, 0x64229e8, 0x6422b68),
        (0x3fc86d0, 509, 0x647e6b8, 0x38db620, 0x7a03c9, 0x647dd08, 0x647de00)]:
    src = body(a)
    assert src[194] == 0xe8 and destination(a, 195, src) == hosts[int(a != f)][0]
    assert src[vk-3:vk] == bytes.fromhex("488d15") and destination(a, vk, src) == base
    assert read(".data.rel.ro", base, 32) == vtable
    assert [i for i in range(32) if base+i in dyn] == [24]
    assert dyn[base+24] == (8, "", cb)
    assert qualifies(fmt, fs, cb) and not u.differences(fmt.frame(fs, 0), t.frame(cb))
    assert destination(cb, 14, body(cb)) == text and read(".rodata", text, 10) == literal
    print("Expected", hex(base), vtable.hex(), hex(cb), method, hex(text), literal.hex(),
          sha(fmt.section(fs)), sha(body(cb)))
    for off, loc, key in [(480, read_loc, b"read.rs"), (493, de_loc, b"de.rs")]:
        sec, delta = caller.place(caller.relocations(cs)[off])
        assert delta == -4 and dyn[loc][0] == 8
        compiled = caller.section(sec)
        actual = read(".data.rel.ro", loc, 24)
        _, nc, lc, cc = struct.unpack("<QQII", compiled)
        _, nt, lt, ct = struct.unpack("<QQII", actual)
        (pos, (kind, idx, add)), = caller.relocations(sec).items()
        assert (pos, kind, add) == (0, 1, 0)
        _, _, file_sec, start, _ = caller.syms[idx]
        assert caller.section(file_sec)[start:start+nc].endswith(b"/src/"+key)
        assert read(".rodata", dyn[loc][2], nt).endswith(b"/serde_json/src/"+key)
        assert (lc, cc, lt, ct) == ((597, 9, 570, 9) if off == 480 else (1750, 17, 1750, 17))
        print("Location suffix", key.decode(), hex(loc), "compiled", lc, cc, "target", lt, ct)
data = code + source
encoded = (json.dumps(dict(target_sha256=u.SHA256, records=rows), indent=2, sort_keys=True)+"\n").encode()
if mode == "--record":
    blob.write_bytes(data)
    doc.write_bytes(encoded)
    sys.exit()
assert blob.read_bytes() == data and doc.read_bytes() == encoded
reg, windows = load(), []
pins = {str(blob):sha(data), str(doc):sha(encoded)}
for idx, row in enumerate(rows):
    start, end = row["start"], row["end"]
    is_caller = start == f
    label = "serde_json deserialize_seq for Vec<alloy_consensus::Header>" if is_caller else "serde_core VecVisitor<alloy_consensus::Header> JSON visit_seq"
    w = dict(id=f"node115-header-seq-{start:x}", target="node115", component="foundation",
             dependency="vendored-crates", start=start, end=end,
             label=f"{label} at {start:#x}",
             target_body_sha256=row["target_body_sha256"], evidence=str(doc),
             source_kind="Rust 1.95.0 ThinLTO serde_json sequence" if is_caller else "Rust 1.95.0 ThinLTO serde_core VecVisitor",
             source=dict(path=str(blob), encoding="binary", offset=row["source_offset"], length=end-start,
                         body_sha256=row["source_body_sha256"]),
             boundary_basis="Complete #115 FDE, sequence symbol and visitor call" if is_caller else "Complete #115 FDE and visitor symbol with 25-entry Header table",
             relocations=dict(path=str(doc), pointer=["records",idx,"relocations"]))
    hits = [v for v in reg["windows"] if v["target"] == "node115"
            and v["start"] < end and v["end"] > start]
    assert hits == [w] or (mode == "--register" and not hits), hits
    windows.append(w)
if mode == "--register":
    upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
