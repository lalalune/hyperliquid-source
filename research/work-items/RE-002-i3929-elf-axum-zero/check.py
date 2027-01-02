"""RE-002 #3929. Match unplaced Axum header ThinLTO sections to node #115."""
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
paths = sorted(p for tag in ("axum-", "bytes-") for p in sorted(root.glob(f"test.{tag}*.o")))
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
        assert kind in (2, 4, 9, 22) and 0 <= i <= len(src)-4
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
    if diff-fields:
        print("differences outside fields", sorted(diff-fields))
    assert status == result
    return out


base = 0x1463900
assert ptr[0x64dfcc8] == base and ends[base] == base+902
caller, = [k for k in sec if target(k).startswith(".text.") and "18set_content_length" in target(k)]
aligned = sys.argv[2:] == ["aligned"]
assert len(sec[caller].data()) == (902 if aligned else 877)
compared = compare(caller, base, "qualified" if aligned else "extent")
refs = {i: (k, dest, add+4) for i,k,dest,add in fix[caller]}
assert len(refs) == len(fix[caller])


def pair(i, j, opcode, kind=2):
    # Separate instruction offsets for two unequal-length bodies.
    if aligned:
        i = j
    k, key, offset = refs[i]
    op = bytes.fromhex(opcode)
    source_op = bytes.fromhex("0f1005") if i == 0x2b7 else op
    assert k == kind and sec[caller].data()[i-len(source_op):i] == source_op
    assert read(".text", base+j-len(op), len(op)) == op
    va = address(base, j)
    print("xref", hex(i), hex(base+j), source_op.hex(), opcode, target(key), offset, hex(va))
    return key, offset, va


def literal(i, j, opcode, length):
    key, off, va = pair(i, j, opcode)
    assert target(key).startswith(".rodata") and off >= 0
    value = read(".rodata", va, length)
    assert sec[key].data()[off:off+length] == value
    print("literal", hex(va), length, value.hex())
    return va, value


# The same header-name halves occur in the lookup and insertion paths.
for i, j, op, va in [(0x17, 0x15, "0f1005", 0x4586f0), (0x23, 0x21, "0f1005", 0x4586e0),
                      (0x2ab, 0x2c1, "0f1005", 0x4586f0), (0x2b7, 0x2c8, "0f100d", 0x4586e0)]:
    assert literal(i,j,op,16)[0] == va
digits = b"".join(b"%02d" % x for x in range(100))
for i,j,op in [(0x89,0x85,"4c8d05"), (0x18b,0x18e,"488d35"), (0x1b2,0x1b5,"488d0d")]:
    assert literal(i,j,op,200) == (0x45b871, digits)

# Test the native zero branch and the three independent loads.
assert read(".text", base+0x58,5) == bytes.fromhex("4885c90f84")
assert address(base,0x5d) == base+0x12d
assert address(base,0x15b) == base+0x2be
zero = 0x63f7a48
for i,op,delta in [(0x130,"488b05",32), (0x13f,"0f1005",16), (0x14e,"0f1005",0)]:
    header, off, va = pair(i,i,op)
    assert header == refs[0x130][1] and off == delta and va == zero+delta
print("zero path", read(".text",base+0x12d,0x32).hex())


def table(key, va, size, slots):
    assert target(key).startswith(DR) and sec[key].data() == read(DR, va, size)
    assert [(s-va,k) for s,k,_ in entries if va <= s < va+size] == [(i,8) for i in slots]
    assert [(i,k,a) for i,k,_,a in fix[key]] == [(i,1,0) for i in slots]
    print("table", key, hex(va), size, sec[key].data().hex())
    for i,_,dest,_ in fix[key]:
        print("edge",hex(va+i),target(dest),hex(ptr[va+i]))
    return {i:dest for i,_,dest,_ in fix[key]}


edges = table(header,zero,40,[0,8])
assert ptr[zero] == 0x63f7a20
assert sec[edges[8]].data() == read(".rodata",ptr[zero+8],1) == b"0"
assert int.from_bytes(read(DR,zero+16,8),"little") == 1
print("zero literal",hex(ptr[zero+8]),"30")
methods = table(edges[0],ptr[zero],40,range(0,40,8))
for i,role in enumerate(("static_clone","static_to_vec","static_to_mut","static_is_unique","static_drop")):
    key = methods[8*i]
    va = ptr[ptr[zero]+8*i]
    assert role in target(key)
    calls = compare(key,va,"raw" if i>=3 else "qualified")
    if i==0:
        assert calls == {22:(edges[0],ptr[zero])}


def location(i,j,op,suffix):
    key, off, va = pair(i,j,op)
    assert off == 0 and len(sec[key].data()) == 24
    (slot,kind,path,add), = fix[key]
    assert (slot,kind) == (0,1)
    n = int.from_bytes(sec[key].data()[8:16],"little")
    size,line,col = struct.unpack("<QII",read(DR,va+8,16))
    native = read(".rodata",ptr[va],size)
    source = sec[path].data()[add:add+n]
    assert native.endswith(suffix) and source.endswith(suffix)
    assert read(DR,va+16,8) == sec[key].data()[16:]
    print("Location",hex(va),hex(ptr[va]),native,line,col,"build length",n)


location(0x22e,0x23e,"4c8d05",b"/src/routing/route.rs")
location(0x331,0x34a,"4c8d05",b"/src/header/map.rs")
location(0x348,0x361,"488d3d",b"/src/lib.rs")
location(0x355,0x36e,"488d3d",b"/src/lib.rs")
literal(0x220,0x230,"488d3d",43)
literal(0x323,0x33c,"488d3d",23)
for i,j,name,debug in [(0x227,0x237,"InvalidHeaderValue",0x2e54d80),
                        (0x32a,0x343,"MaxSizeReached",0x2e549b0)]:
    key,off,va = pair(i,j,"488d0d")
    assert off == 0 and ptr[va+24] == debug and debug in ends
    assert name in target(table(key,va,32,[24])[24])

# Follow all local direct calls starting at the two HeaderMap methods.
queue = []
for i,j,role in [(0x35,0x33,"contains_key"), (0x2d3,0x2ec,"try_insert2")]:
    k,a,v = pair(i,j,"e8",4)
    assert role in target(k) and a==0
    queue.append((k,v))
seen = {}
for k,v in queue:
    if v in seen:
        assert seen[v] == k
        continue
    seen[v] = k
    status = {0x14678d0:"different",0x14670d0:"raw"}.get(v,"qualified")
    calls = compare(k,v,status)
    if status == "different":
        continue
    for i,kind,dest,add in fix[k]:
        if target(dest).startswith(".text.") and kind in (4,9):
            assert add == -4
            va = calls[i][1]
            queue.append((dest,ptr[va] if kind==9 else va))
assert set(seen) == {0x14676d0,0x1463d00,0x1467410,0x14678d0,0x1467c80,0x1464240,0x14670d0,0x1463c90}

# TLS instruction rewrites remain outside the field mask. Do not claim
# these as equal instructions even though both native offsets agree.
reserve = 0x14678d0
key = seen[reserve]
tls = [(i,dest,add) for i,kind,dest,add in fix[key] if kind==22]
assert len(tls)==2 and tls[0][1:]==tls[1][1:] and "RandomState" in target(tls[0][1])
for (i,_,_), op, native in zip(tls, ("4c8b3d","48033d"), ("49c7c7","488dbf")):
    assert sec[key].data()[i-3:i+4] == bytes.fromhex(op+"00000000")
    field = read(".text", reserve+i-3,7)
    assert field[:3] == bytes.fromhex(native) and struct.unpack("<i", field[3:])[0] == -1104
    print("TLS",hex(reserve+i-3),op,field.hex())

# Corruption controls use the same complete table, checks and target reads.
def valid(start, data, links, code):
    if len(data)!=40 or data!=sec[header].data():
        return False
    if links.get(start)!=ptr[zero] or links.get(start+8)!=ptr[zero+8]:
        return False
    if any(links.get(start+i) is not None for i in (16,24,32)):
        return False
    if any(links.get(ptr[zero]+i)!=ptr[ptr[zero]+i] for i in methods):
        return False
    if len(code)!=0x32:
        return False
    for i in (0x130,0x13f,0x14e):
        rel = struct.unpack_from("<i",code,i-0x12d)[0]
        if base+i+4+rel != start+refs[i][2]:
            return False
    return True


data = read(DR,zero,40)
code = read(".text",base+0x12d,0x32)
assert valid(zero,data,ptr,code)
assert not valid(zero+8,read(DR,zero+8,40),ptr,code)
assert not valid(zero,data[:-1],ptr,code)
assert not valid(zero,data,ptr,code[:-1])
for i in (zero,zero+8,ptr[zero],ptr[zero]+32):
    assert not valid(zero,data,ptr | {i:ptr[i]+1},code)
for i in range(40):
    changed = bytearray(data)
    changed[i] ^= 1
    assert not valid(zero,changed,ptr,code)
for i in (0x130,0x13f,0x14e):
    changed = bytearray(code)
    changed[i-0x12d] ^= 1
    assert not valid(zero,data,ptr,changed)
print("rejected shifted and short header, short code, four misdirected slots,"
      " 40 header mutations, three changed loads")

if aligned:
    # All 28 source fields, including two references to unwrap_failed.
    assert len(compared)==28 and all(kind in (2,4,9) for _,kind,_,_ in fix[caller])
    got = {i:(dest,slot) for i,kind,dest,_ in fix[caller] if kind==9
           for slot in [compared[i][1]]}
    for i,name,slot,va in [
        (590,"unwrap_failed",0x64df6a0,0x1680c30),
        (599,"_rjem_malloc",0x64df480,0x6355830),
        (654,"From$LT$alloc..vec..Vec",0x64df948,0x161cc70),
        (858,"unwrap_failed",0x64df6a0,0x1680c30),
        (871,"panic_const_sub_overflow",0x64df848,0x1681e40),
        (884,"panic_const_add_overflow",0x64df520,0x1681da0),
        (898,"handle_error",0x64df498,0x141e264),
    ]:
        dest,native = got.pop(i)
        assert name in target(dest) and native==slot and ptr[slot]==va and va in ends
        if i==654:
            conversion = compare(dest,va,"qualified")
            for field,base_va in [(57,0x64040e8),(109,0x6404008),(133,0x6403fc0),(154,0x64040c0)]:
                table_key, address_ref = conversion[field]
                assert (ptr[address_ref] if field in (57,154) else address_ref) == base_va
                slots = table(table_key,base_va,40,range(0,40,8))
                assert all(ptr[base_va+off] in ends for off in slots)
                if field==133:
                    assert base_va != ptr[zero] and table_key != edges[0]
                    assert all(ptr[base_va+offset]==ptr[ptr[zero]+offset] for offset in (8,16))
                    assert address(ptr[base_va],22)==base_va
            assert conversion[70][1] == 0x64df480
    assert got == {633:("memcpy",0x64df508)}
    info, = [k for s,k,a in entries if s==0x64df508]
    assert info & 0xffffffff == 6
    dynsym = ELFFile(BytesIO(node)).get_section_by_name(".dynsym")
    assert dynsym.get_symbol(info>>32).name=="memcpy"
    print("GLOB_DAT 0x64df508 memcpy")
