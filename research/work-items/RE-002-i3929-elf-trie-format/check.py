"""RE-002 #3929. Recover the Nibbles display objects and their incoming method slots."""
from hashlib import sha256
import json
import lzma
from pathlib import Path
import re
import struct
import sys

import capstone
sys.path.insert(0, "tools")
import unwind_compare_115 as u
from vaults_registry_i3925 import load, upsert_windows

if not __debug__:
    raise RuntimeError("enable assertions")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("node #115", u.SHA256)
mode, out = sys.argv[1:]
assert mode in ("--record", "--register", "--check")
root = Path(__file__).resolve().parent.relative_to(Path.cwd())
doc, blob = root/"records.json", root/"bodies.bin"
already = {0x5bcc570, 0x5bd6b90, 0x5bd6cd0}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
rows, sections, hooks, pairs = [], {}, {}, {}
data = bytearray()
audit = {}
with lzma.open("research/work-items/RE-002-node115-data-objects/objects.tsv.xz", "rt") as inp:
    for line in inp:
        a, n, label, equal, *_ = line.split("\t")
        if n.isdigit():
            audit[int(a, 16)] = (int(n), label, int(equal))


def sha(b):
    return sha256(b).hexdigest()


def get(case):
    path, = (Path(out)/case).glob("probe.path.*.rcgu.o")
    return u.Object(path.read_bytes())


def body(a):
    return t.body(a, t.fdes[a]["end"]-a)


def read(sec, a, n):
    p = t._offset(sec, a)
    assert t._offset(sec, a+n-1) == p+n-1
    return t.data[p:p+n]


def disp(f, raw, k):
    return f+k+4+struct.unpack_from("<i", raw, k)[0]


def symbol(obj, tag):
    (names, s, x, n), = [r for r in obj.functions() if tag in r[0][0]]
    assert x == 0 and n == len(obj.section(s))
    return names[0], s


def valid(f, raw, b, rel):
    return u.same_code(b, [(r["offset"], 4) for r in rel], raw) and all(
        disp(f, raw, r["offset"]) == r["destination"] for r in rel)


# Get both object-method associations from the compiler, independent of table contents.
vt = get("tables")
_, inspect = symbol(vt, "7inspect17h")
for depth, (r, i, add) in enumerate(vt.relocations(inspect).values(), 1):
    assert (r, add) == (2, -4)
    s = vt.syms[i][2]
    (j, (r, i, add)), = vt.relocations(s).items()
    assert (j, r, add) == (24, 1, 0)
    hooks[depth] = vt.section(s), vt.section(vt.syms[i][2])
    assert len(hooks[depth][0]) == 32 and "Debug" in vt.symbol(i)
    print("vtable", depth, s, vt.symbol(i), hooks[depth][0].hex())
assert len(hooks) == 2
for depth, case in enumerate(("direct", "one", "two")):
    o = get(case)
    name, s = symbol(o, "Debug")
    b = o.section(s)
    if depth:
        assert b == hooks[depth][1]
    sections[depth] = b
    pos = len(data)
    data.extend(b)
    rel = sorted(o.relocations(s).items())
    assert [(r, add) for _, (r, i, add) in rel] == [(2,-4), (2,-4), (9,-4), (2,-4)]
    mask = [(k, 4) for k, _ in rel]
    helper, hs = symbol(o, "LowerHex")
    assert o.symbol(rel[0][1][1]) == helper
    assert o.symbol(rel[2][1][1]).endswith("4core3fmt5write")
    template, empty = [o.section(o.syms[rel[q][1][1]][2]) for q in (1, 3)]
    assert len(template) == 21 and empty == b"Nibbles(0x)"
    print("source", depth, name, s, len(b), sha(b), empty.hex(), template.hex())
    hits = [f for f in sorted(t.fdes) if t.fdes[f]["end"]-f == len(b)
            and u.same_code(b, mask, body(f))]
    assert len(hits) == 4
    for f in hits:
        raw = body(f)
        assert not u.differences(o.frame(s, 0), t.frame(f))
        hexfn, fmt, slot, base = [disp(f, raw, k) for k, _ in rel]
        assert slot == 0x64df6f0 and t.slots[slot] == "0x1680500"
        assert fmt == base+11 and read(".rodata", base, 32) == empty+template
        assert read(".rodata", base+1, 32) != empty+template
        pairs[base] = empty+template
        helper_code = o.section(hs)
        hfields = [(k, 4) for k in sorted(o.relocations(hs))]
        assert len(helper_code) == 428 and len(hfields) == 8
        assert u.same_code(helper_code, hfields, body(hexfn))
        slots = sorted(a for a, dest in t.slots.items() if dest == hex(f))
        assert bool(slots) == bool(depth)
        for a in slots:
            assert read(".data.rel.ro", a-24, 32) == hooks[depth][0]
            assert [x for x in range(a-24,a+8) if x in t.slots] == [a]
        fields = [dict(offset=k, width=4, kind=r, addend=add, symbol=o.symbol(i),
                       destination=disp(f, raw, k), raw=raw[k:k+4].hex())
                  for k, (r, i, add) in rel]
        assert valid(f, raw, b, fields) and not valid(f, raw[:-1], b, fields)
        for k in [0] + [k for k, _ in mask]:
            assert not valid(f, raw[:k]+bytes([raw[k]^1])+raw[k+1:], b, fields)
        eq = sum(x == y for x, y in zip(raw, b))
        print("body", hex(f), len(b), depth, eq, len(b)-16, hex(hexfn), hex(base),
              list(map(hex, slots)), "prior" if f in already else "new")
        rows.append(dict(start=f, end=f+len(b), fde=t.fdes[f]["fde"], depth=depth,
                         method_slots=slots, source_offset=pos, symbol=name, source_body_sha256=sha(b),
                         target_body_sha256=sha(raw), raw_equal=eq, relocations=fields,
                         helper_sha=sha(helper_code), helper_target_body_sha256=sha(body(hexfn)),
                         helper_fields=hfields))
assert sections[0] != sections[2] and len(sections[0]) == len(sections[2])
# Two further producers share the direct formatter's data but differ in extent.
for f, depth in [(0x43507a0, 1), (0x4350cb0, 2)]:
    raw = body(f)
    ins = list(md.disasm_lite(raw, f))
    assert sum(n for _, n, _, _ in ins) == len(raw) == len(sections[depth])+6
    edges = [(ip, op, disp(f, raw, ip+n-4-f)) for ip, n, op, arg in ins if "[rip" in arg]
    assert [v for _, _, v in edges] == [0x43be570, 0x7cb3b2, 0x64df6f0, 0x7cb3a7]
    assert [op for _, op, _ in edges] == ["lea","lea","call","lea"]
    print("unequal", hex(f), len(raw), sha(raw), [(hex(ip), hex(a)) for ip, _, a in edges])
assert len(pairs) == 8
for base, b in sorted(pairs.items()):
    assert {m.start() for m in re.finditer(re.escape(b), t.data)} == set(pairs)
    parts = [audit[base+k] for k in (0,11,22)]
    assert [r[0] for r in parts] == [11,11,10] and not any(r[2] for r in parts)
    print("data", hex(base), b.hex(), parts)
fresh = [r for r in rows if r["start"] not in already]
assert len(fresh) == 9 and len(rows) == 12
for group in (rows, fresh):
    size = sum(r["end"]-r["start"] for r in group)
    print("summary", len(group), size, sum(r["raw_equal"] for r in group),
          size-16*len(group), "method slots", sum(len(r["method_slots"]) for r in group))
encoded = (json.dumps(dict(target_sha256=u.SHA256, records=rows), indent=2)+"\n").encode()
if mode == "--record":
    blob.write_bytes(data)
    doc.write_bytes(encoded)
    sys.exit()
assert doc.read_bytes() == encoded and blob.read_bytes() == data
registry = load()
pins = {str(blob):sha(data), str(doc):sha(encoded)}
groups = {"dep-rust-core-02":[], "dep-vendored-crates-06":[]}
for idx, row in enumerate(rows):
    a, end, depth = row["start"], row["end"], row["depth"]
    existing = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < end and w["end"] > a]
    if a in already:
        old, = existing
        assert (old["start"], old["end"]) == (a, end)
        continue
    w = dict(id=f"node115-trie-debug-{a:x}", target="node115", component="foundation",
             dependency="rust-core" if depth else "vendored-crates", start=a, end=end,
             label=f"Debug for {'&'*depth}nybbles::Nibbles (0.4.8, ruint 1.20.0) at {a:#x}",
             target_body_sha256=row["target_body_sha256"], evidence=str(doc),
             source_kind="Rust 1.95.0 ThinLTO Debug monomorphization",
             source=dict(path=str(blob), encoding="binary", offset=row["source_offset"],
                         length=end-a, body_sha256=row["source_body_sha256"]),
             boundary_basis="Complete #115 FDE and compiled symbol, format pair and LowerHex edge",
             relocations=dict(path=str(doc), pointer=["records",idx,"relocations"]))
    assert existing == [w] or (mode == "--register" and not existing), (hex(a),existing)
    groups["dep-rust-core-02" if depth else "dep-vendored-crates-06"].append(w)
if mode == "--register":
    for shard, windows in groups.items():
        upsert_windows(windows, shard=f"research/byte-windows/{shard}.json", evidence=pins)
else:
    assert pins.items() <= registry["evidence_sha256"].items()
