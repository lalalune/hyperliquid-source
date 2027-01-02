"""RE-002 #3929. Match unplaced Hyper upgrade ThinLTO sections to node #115."""
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import fde_extents

if not __debug__:
    raise RuntimeError("assertions required")

sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(node).hexdigest() == sha
print("node #115", sha)
ends = {f["start"]: f["end"] for f in fde_extents(node)[1]}
secs = {s["name"]: s for s in sections(node)}
DR = ".data.rel.ro"


def read(name, addr, size):
    s = secs[name]
    offset = addr - s["address"]
    assert 0 <= offset <= s["size"] - size
    i = s["offset"] + offset
    return node[i:i+size]


dyn = secs[".rela.dyn"]
entries = list(struct.iter_unpack("<QQq", read(".rela.dyn", dyn["address"], dyn["size"])))
ptr = {s: a for s, k, a in entries if k == 8}

# Resolve inter-CGU definitions by exact mangled name. Keep object-local
# section indices distinct even when multiple names or functions coincide.
sec = {}
symbols = {}
definitions = {}
fix = defaultdict(list)
root = Path(sys.argv[1])
paths = sorted(p for tag in ("upgrade.", "hyper-", "tokio-") for p in sorted(root.glob(f"test.{tag}*.o")))
for unit, path in enumerate(paths):
    data = path.read_bytes()
    print("object", unit, sha256(data).hexdigest())
    obj = ELFFile(BytesIO(data))
    assert obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64"
    for idx, s in enumerate(obj.iter_sections()):
        sec[unit, idx] = s
    symbols[unit] = list(obj.get_section_by_name(".symtab").iter_symbols())
    for sym in symbols[unit]:
        if sym["st_info"]["bind"] == "STB_GLOBAL" and isinstance(sym["st_shndx"], int):
            assert sym.name not in definitions
            definitions[sym.name] = unit, sym

for (unit, _), s in sec.items():
    if s["sh_type"] != "SHT_RELA":
        continue
    for f in s.iter_relocations():
        sym = symbols[unit][f["r_info_sym"]]
        u = unit
        if sym["st_shndx"] == "SHN_UNDEF":
            u, sym = definitions.get(sym.name, (unit, sym))
        dest = (u, sym["st_shndx"]) if isinstance(sym["st_shndx"], int) else sym.name
        fix[unit, s["sh_info"]].append((f["r_offset"], f["r_info_type"], dest,
                                        sym["st_value"] + f["r_addend"]))


def target(key):
    return sec[key].name if key in sec else key


def address(va, offset):
    return va + offset + 4 + struct.unpack("<i", read(".text", va+offset, 4))[0]


def table(key, va, length):
    data = sec[key].data()
    assert target(key).startswith(DR) and len(data) == length
    assert data == read(DR, va, length)
    slots = [0, *range(24, length, 8)]
    assert [(i, k, a) for i, k, _, a in fix[key]] == [(i, 1, 0) for i in slots]
    assert sorted((s-va, k) for s, k, _ in entries if va <= s < va+length) == [
        (i, 8) for i in slots]
    print("table", hex(va), key, data.hex())
    return {i: dst for i, _, dst, _ in fix[key]}


def compare(key, va, result):
    src = sec[key].data()
    raw = read(".text", va, ends[va]-va)
    assert target(key).startswith(".text.")
    print("FDE", hex(va), len(raw), "source", key, len(src), target(key))
    print("node", raw.hex())
    print("object", src.hex())
    fields = set()
    out = {}
    for i, kind, dest, add in fix[key]:
        assert kind in (2, 4, 9) and 0 <= i <= len(src)-4
        assert not fields.intersection(range(i, i+4))
        fields.update(range(i, i+4))
        ref = address(va, i) if result in ("raw", "qualified") else None
        out[i] = (dest, ref)
        print("rel", i, kind, target(dest), add, hex(ref) if ref else "-",
              hex(ptr[ref]) if ref in ptr else "-")
    if len(src) != len(raw):
        assert result == "extent"
        print("extent mismatch")
        return out
    diff = {i for i, (x, y) in enumerate(zip(raw, src)) if x != y}
    status = "raw" if not diff else "qualified" if diff <= fields else "different"
    print(status, "equal", len(raw)-len(diff), "outside", len(raw)-len(fields)-len(diff-fields),
          "/", len(raw)-len(fields))
    assert status == result
    return out


base = 0x6452480
io = base + 64
full, = [key for key, rows in fix.items() if target(key).startswith(DR)
         and any(i == 24 and "AddrStream" in target(dst) and "poll_read" in target(dst)
                 for i, _, dst, _ in rows)]
full_edges = table(full, io, 88)
write = full_edges[72]
small = table(write, base, 64)
assert ptr[io+72] == base
for i, key in small.items():
    j = i+8 if i else 0
    assert full_edges[j] == key and ptr[io+j] == ptr[base+i]
for i, dst in full_edges.items():
    print("slot", i, hex(ptr[io+i]), target(dst))

for i, label, status in [
    (0, "drop_in_place", "qualified"), (24, "poll_read", "qualified"),
    (32, "poll_write", "qualified"), (40, "poll_flush", "raw"),
    (48, "poll_shutdown", "extent"), (56, "poll_write_vectored", "qualified"),
    (64, "is_write_vectored", "raw"), (80, "__hyper_type_id", "qualified"),
]:
    key = full_edges[i]
    assert label in target(key)
    refs = compare(key, ptr[io+i], status)
    if i in (24, 32, 56):
        (helper, va), = refs.values()
        assert va == {24: 0x5cdfa50, 32: 0x5cdfc90, 56: 0x5cf2650}[i]
        compare(helper, va, {24: "extent", 32: "different", 56: "qualified"}[i])
    if i == 80:
        pool, va = refs[6]
        print("TypeId", hex(va), read(".rodata", va, 16).hex(), target(pool))
        offset = fix[key][0][3] + 4
        token = sec[pool].data()[offset:offset+16]
        assert len(token) == 16 and token != read(".rodata", va, 16)
        print("source TypeId", token.hex())

# Find the poll caller by its edge to the full Io descriptor. Validate
# the argument setup on each side without equating stack-frame offsets.
caller, = [(key, i) for key, rows in fix.items() for i, k, dst, add in rows
           if dst == full and "UpgradeableConnection" in target(key)
           and k == 2 and add == -4]
key, field = caller
pending, = [dst for i, k, dst, a in fix[key]
            if i == field+25 and k == 9 and a == -4]
assert "Pending7fulfill" in target(pending)
prefix = sec[key].data()[:field]
start = prefix.rindex(bytes.fromhex("bf60000000"))
snip = sec[key].data()[start:field+29]
print("caller", key, target(key), field, snip.hex())
assert ends[0x2a66330] == 0x2a66330 + 17196
site = 0x2a699cd
raw = read(".text", site, 0x2a69a72-site)
print("caller", hex(site), raw.hex())
for buf in (raw, snip):
    assert buf.startswith(bytes.fromhex("bf60000000ff15"))
    assert bytes.fromhex("0f1158300f1150200f1148100f1100") in buf
    assert buf[-32:-29] == bytes.fromhex("488d05") and buf[-6:-4] == b"\xff\x15"
    assert buf[-40:-36] == bytes.fromhex("48898424") == buf[-25:-21]
    assert buf[-17:-13] == bytes.fromhex("488db424")
    obj, = struct.unpack_from("<I", buf, len(buf)-36)
    assert struct.unpack_from("<I", buf, len(buf)-21)[0] == obj + 8
    assert struct.unpack_from("<I", buf, len(buf)-13)[0] == obj
assert ptr[address(site, 7)] == 0x6355830
assert address(0x2a69a52, 3) == io
got = address(0x2a69a6c, 2)
assert got == 0x64e7128 and ptr[got] == 0x2e70270
edges = compare(pending, ptr[got], "qualified")
assert edges[0x7b][1] == 0x64f2840
assert all(edges[x][1] == 0x64f2830 for x in (0x91, 0xa5, 0x186))
assert ptr[0x64f2830] == 0x6457e20

# Check GLOB_DAT imports via the original dynsym indices.
dynamic = ELFFile(BytesIO(node)).get_section_by_name(".dynsym")
imports = {s: dynamic.get_symbol(k >> 32).name for s, k, a in entries if k & 0xffffffff == 6}
for start, i, symbol in [(0x2dfded0, 22, "close"), (0x2dfded0, 54, "close"),
                         (0x2e4bed0, 16, "shutdown"), (0x2e4bed0, 27, "__errno_location")]:
    slot = address(start, i)
    assert imports[slot] == symbol
    print("GLOB_DAT", hex(start+i), hex(slot), symbol)
loc = address(0x2e4bed0, 73)
size, line, col = struct.unpack("<QII", read(DR, loc+8, 16))
path = read(".rodata", ptr[loc], size)
assert path.endswith(b"/tokio/src/io/poll_evented.rs") and (line, col) == (302, 26)
print("location", hex(loc), hex(ptr[loc]), path, line, col)

# Follow the object references in Pending instead of selecting functions by length.
assert edges[105] == edges[447]
for i in (75, 105, 364, 455):
    dst, va = edges[i]
    calls = compare(dst, va, "qualified")
    if i == 105:
        box, addr = calls[169]
        assert "hyper..upgrade..Io" in target(box) and addr == 0x2e6fc50
        compare(box, addr, "qualified")

for i in (221, 416):
    dst, va = edges[i]
    literal = sec[dst].data()
    assert literal == read(".rodata", va, len(literal))
    print("literal", hex(va), literal)
value, va = edges[268]
assert sec[value].data() == read(DR, va, 32)
(slot, kind, method, add), = fix[value]
assert (slot, kind, add) == (24, 1, 0) and "Value" in target(method)
assert ptr[va+24] in ends
print("Value", hex(va), sec[value].data().hex(), target(method), hex(ptr[va+24]))
loc_key, va = edges[423]
assert read(DR, va+16, 8) == sec[loc_key].data()[16:]
(_, _, path_key, off), = fix[loc_key]
size = int.from_bytes(sec[loc_key].data()[8:16], "little")
source = sec[path_key].data()[off:off+size]
native = read(".rodata", ptr[va], int.from_bytes(read(DR, va+8, 8), "little"))
assert source.endswith(b"/hyper-0.14.29/src/upgrade.rs")
assert native.endswith(b"/hyper/src/upgrade.rs")
meta_file = ptr[0x6457e20+96]
assert meta_file != ptr[va] and read(".rodata", meta_file, len(native)) == native
print("distinct path addresses", hex(meta_file), hex(ptr[va]))
print("upgrade Location", hex(va), read(DR, va, 24).hex(), native, size, "source path differs")
site_key, site_va = edges[145]
assert sec[site_key].data() == read(".data", site_va, 24)
print("callsite", hex(site_va), hex(ptr[site_va]), sec[site_key].data().hex())

# Recover all RR04 back-edges at distance 136. Test the last method and
# shared slots separately from the previously reported write methods.
def in_relro(v):
    start = secs[DR]["address"]
    return start <= v < start + secs[DR]["size"]


def pair(v, links):
    if links.get(v+136) != v or links.get(v) not in ends or links[v] != links.get(v+64):
        return False
    if read(DR, v+8, 16) != read(DR, v+72, 16):
        return False
    if not all(links[v+i] == links[v+i+72] for i in range(24, 64, 8)):
        return False
    if any(links[v+i] not in ends for i in [0, 24, 32, 40, 48, 56, 88, 144]):
        return False
    fn = links[v+144]
    code = read(".text", fn, ends[fn]-fn)
    template = sec[full_edges[80]].data()
    return len(code) == len(template) and code[:6]+code[10:] == template[:6]+template[10:]


candidates = sorted(v for s, v in ptr.items() if in_relro(s) and in_relro(v) and s-v == 136)
tables = [v for v in candidates if pair(v, ptr)]
assert len(candidates) == 19 and 0x6453b08 in candidates and 0x6453b08 not in tables
print("excluded", *(hex(v) for v in candidates if v not in tables))
assert len(tables) == 8 and base in tables
for v in tables:
    assert pair(v, ptr)
    fn = ptr[v+144]
    pool = address(fn, 6)
    print("pair", hex(v), read(DR, v+8, 16).hex(), hex(v+136), hex(fn),
          hex(pool), read(".rodata", pool, 16).hex(),
          *(f"{i}:{hex(ptr[v+i])}" for i in range(0, 152, 8) if v+i in ptr))
for field, new in [(136, base+8), (64, ptr[tables[0]]), (128, ptr[base+24]),
                   (144, ptr[base+40]), (88, ptr[base+88]+1)]:
    assert not pair(base, ptr | {base+field: new})
    print("rejected", hex(base+field), hex(new))
assert read(DR, tables[0]+8, 8) != sec[write].data()[8:16]
assert read(DR, base+8, 64) != sec[write].data()
print("rejected 32-byte receiver and +8 start")
