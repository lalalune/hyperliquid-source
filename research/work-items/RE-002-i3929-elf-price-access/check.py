"""Predict the two PLT32 calls of each #115 nonzero price sequence access."""
import bisect
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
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
print("Linux AMD64 #115", u.SHA256)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
starts = sorted(t.fdes)
out = Path(__file__).resolve().parent.relative_to(Path.cwd())


def sha(src):
    return sha256(src).hexdigest()


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


def raw(sec, va, n):
    off = t._offset(sec, va)
    assert t._offset(sec, va+n-1) == off+n-1
    return t.data[off:off+n]


def relative(b, f, k):
    return f+k+4+struct.unpack_from("<i", b, k)[0]


def place(f, look, price):
    candidate = bytearray(source)
    for k, dest in ((15, look), (59, price)):
        _, _, add = fields[k]
        struct.pack_into("<i", candidate, k, dest+add-(f+k))
    return bytes(candidate)


# Require complete named STT_FUNC sections and actual PLT32 relocations.
candidates = []
for path in sorted(Path(sys.argv[1]).glob("first/release/deps/*.json_struct_readers.*.rcgu.o")):
    o = u.Object(path.read_bytes())
    for names, s, x, n in o.functions():
        name = names[0]
        if "9SeqAccess12next_element" in name and "7structs3qty2Px" in name:
            assert x == 0 and n == len(o.section(s))
            candidates.append((path.name, name, o, s))
(objname, name, obj, section), = candidates
source = obj.section(section)
fields = obj.relocations(section)
assert len(source) == 69 and sorted(fields) == [15, 59]
for k, substring in ((15, "has_next_element"), (59, "7structs3qty2Px")):
    kind, i, add = fields[k]
    assert (kind, add) == (4, -4) and substring in obj.symbol(i)
    assert source[k-1:k+4] == b"\xe8"+bytes(4)
    print("RELA", k, kind, add, obj.symbol(i))
print("object", objname, section, name, source.hex())


def callee(k):
    _, typ, s, x, n = obj.syms[fields[k][1]]
    assert s and not x and (not n or n == len(obj.section(s)))
    return s


def fits(s, f):
    assert all(r in (2, 4, 9) and add == -4 for r, i, add in obj.relocations(s).values())
    return u.same_code(obj.section(s), [(j, 4) for j in obj.relocations(s)], body(f))


look_s, price_s = callee(15), callee(59)
print("callees", look_s, len(obj.section(look_s)), price_s, len(obj.section(price_s)))
matched = {f for f in starts if t.fdes[f]["end"]-f == len(source) and fits(section, f)}
assert matched == {0x3eeca10, 0x3eecd90, 0x3eeedf0}
# Reuse the seven-type comparison for the identities. Recheck the
# bindings on the authenticated image before selecting any payload.
family = Path("research/work-items")/"RE-002-i3929-elf-quantity-tables/offline.log"
tables = {}
for line in family.read_text(encoding="utf-8").splitlines():
    if line.startswith("table ") and " PxPriv " in line:
        a, f = int(line.split()[1], 16), int(line.split()[4], 16)
        tables[a] = f
assert len(tables) == 9
dyn = t.secs[".rela.dyn"]
rels = {a: (kind, v) for a, kind, v in struct.iter_unpack("<QQq", raw(".rela.dyn", dyn["address"], dyn["size"]))}
template = b"\x0aNonZeroU64\xc0\x0b for PxPriv\x00"
for a, f in tables.items():
    assert raw(".data.rel.ro", a, 32) == struct.pack("<4Q", 0, 0, 1, 0)
    assert [(j, rels[a+j]) for j in range(32) if a+j in rels] == [(24, (8, f))]
    assert raw(".rodata", relative(body(f), f, 37), len(template)) == template
# Derive all direct E8 callers on instruction boundaries. A payload
# must be reached directly from each such caller and load one of the
# price tables twice via distinct LEAs. No call in 'matched' is used.
text = t.secs[".text"]
base = text["address"]
buf = raw(".text", base, text["size"])
callers = defaultdict(set)
for m in re.finditer(b"\xe8", buf[:-4]):
    ip = base+m.start()
    dst = relative(buf, base, m.start()+1)
    if dst not in matched:
        continue
    f = starts[bisect.bisect_right(starts, ip)-1]
    if f not in matched and (ip, 5, "call", hex(dst)) in md.disasm_lite(body(f), f):
        callers[dst].add((f, ip))


def calls(f):
    return [(ip, int(arg, 16)) for ip, n, op, arg in md.disasm_lite(body(f), f)
            if n == 5 and op == "call" and arg.startswith("0x") and int(arg, 16) in t.fdes]


def loads(f):
    b = body(f)
    return [(ip, relative(b, f, ip-f+3)) for ip, n, op, arg in md.disasm_lite(b, f)
            if n == 7 and op == "lea" and "[rip " in arg and relative(b, f, ip-f+3) in tables]


def extent(f):
    return [hex(f), hex(t.fdes[f]["end"]), hex(t.fdes[f]["fde"])]


placements = {}
for f in sorted(matched):
    look, = [g for g in starts if abs(g-f) < 2**20 and t.fdes[g]["end"]-g == len(obj.section(look_s)) and fits(look_s, g)]
    assert callers[f]
    witness = []
    for parent, ip in sorted(callers[f]):
        pool = [(site, g, loads(g)) for site, g in calls(parent) if g not in matched]
        site, g, refs = next(r for r in pool if len(r[2]) == 2)
        assert {a for _, a, rr in pool if len(rr) == 2} == {g}
        assert refs[0][1] == refs[1][1]
        witness.append((g, refs[0][1]))
        print("witness", *extent(parent), hex(ip), hex(site), *extent(g),
              [(hex(i), hex(a)) for i, a in refs])
    (payload, table), = set(witness)
    placements[f] = look, payload, table
    assert u.cause(obj.frame(look_s, 0), t.frame(look)) in ("equal", "padding")
    print("lookahead", *extent(look), sha(obj.section(look_s)), sha(body(look)),
          sorted(obj.relocations(look_s)), u.cause(obj.frame(look_s, 0), t.frame(look)))
assert len({v[1] for v in placements.values()}) == 3
assert sum(map(len, callers.values())) == 5

# Compare only after using the outside witnesses to place all calls.
rows, linked = [], b""
for f, (look, price, table) in placements.items():
    actual = body(f)
    placed = place(f, look, price)
    assert placed == actual
    assert len(body(price)) == 1638 != len(obj.section(price_s))
    assert u.cause(obj.frame(section, 0), t.frame(f)) == "equal"
    assert place(f, look+8, price) != actual != place(f, look, price+8)
    assert not fits(section, look)
    for alt in placements.values():
        if alt[1] != price:
            assert place(f, look, alt[1]) != actual
    for j in range(len(placed)):
        changed = bytearray(placed)
        changed[j] ^= 1
        assert changed != actual
        assert u.same_code(source, [(15, 4), (59, 4)], changed) == (15 <= j < 19 or 59 <= j < 63)
    score = sum(x == y for x, y in zip(source, actual))
    rows.append(dict(start=f, end=f+len(actual), fde=t.fdes[f]["fde"], source_offset=len(linked),
                     target_body_sha256=sha(actual), placed_sha256=sha(placed),
                     lookahead=look, payload=price, table=table, raw_equal=score,
                     callers=sorted(callers[f]), frame="equal"))
    linked += placed
    print("placed", *extent(f), hex(look), hex(price), hex(table), score, placed.hex(), sha(placed))
print("totals", sum(row["raw_equal"] for row in rows), len(linked), "outside", len(linked)-24)
doc, binary = out/"records.json", out/"linked-code.bin"
encoded = (json.dumps(dict(target_sha256=u.SHA256, source_hex=source.hex(), symbol=name,
                           object=objname, section=section, fields=[
                               dict(offset=k, kind=r, addend=a, symbol=obj.symbol(i))
                               for k, (r, i, a) in sorted(fields.items())], windows=rows), indent=2)+"\n").encode()
mode = sys.argv[2]
assert mode in ("--record", "--compare", "--register", "--check")
if mode == "--record":
    doc.write_bytes(encoded)
    binary.write_bytes(linked)
    sys.exit()
assert doc.read_bytes() == encoded and binary.read_bytes() == linked
if mode == "--compare":
    sys.exit()
entries = []
for row in rows:
    f = row["start"]
    entries.append(dict(
        id=f"node115-elf-px-access-{f:x}", target="node115", component="assets",
        dependency="vendored-crates", start=f, end=row["end"],
        label=f"serde_core SeqAccess::next_element via PxPriv, two calls placed from outside witnesses ({f:#x})",
        source_kind="Rust 1.95.0 ThinLTO serde_core 1.0.229 and serde_json 1.0.152, CGU 1, placed PLT32",
        boundary_basis="Complete FDE and STT_FUNC, direct callers reaching matching price vtable",
        target_body_sha256=row["target_body_sha256"], evidence=str(doc),
        source=dict(path=str(binary), encoding="binary", offset=row["source_offset"],
                    length=row["end"]-f, body_sha256=row["placed_sha256"]), relocations=None))
pins = {str(doc): sha(encoded), str(binary): sha(linked)}
reg = load()
for entry in entries:
    hits = [w for w in reg["windows"] if w["target"] == "node115"
            and w["start"] < entry["end"] and w["end"] > entry["start"]]
    assert hits == [entry] or (mode == "--register" and not hits), hits
if mode == "--register":
    upsert_windows(entries, shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
