"""Static RE-005 bridge insert comparison, run from repository root."""
from pathlib import Path
from hashlib import sha256
from subprocess import check_output, check_call
from tempfile import TemporaryDirectory
from struct import pack, unpack_from
from io import BytesIO
import sys
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
digest = sha256(image).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3917 Linux x86-64 #115", digest, sys.version.split()[0], elftools.__version__)
for cmd in ("rustc", "ar", "readelf"):
    print(check_output([cmd, "--version"], text=True).splitlines()[0])
elf = ELFFile(BytesIO(image))


def read(va, size):
    off, = elf.address_offsets(va, size)
    return image[off:off+size]


def dest(data, base, off):
    return base + off + 4 + unpack_from("<i", data, off)[0]


bounds = {0x3689150:562, 0x454e530:320, 0x455f840:144, 0x45789c0:566, 0x4532890:204}
frames = check_output(["readelf", "-wf", node])
for va, size in bounds.items():
    needle = f"pc={va:016x}..{va+size:016x}"
    assert frames.count(needle.encode()) == 1
    print("FDE", needle)
del frames
caller = read(0x368932e, 5)
assert caller[0] == 232 and dest(caller, 0x368932e, 1) == 0x454e530
print("0x368932e", caller.hex(), "-> 0x454e530")
rela = check_output(["readelf", "-Wr", node], text=True).splitlines()
for slot, name in {
    0x64eaea8:"455f840", 0x64df6b8:"1680e80", 0x64df4c0:"1680cab",
    0x648f368:"44f0e9", 0x64e6730:"43bc210", 0x64df568:"memmove",
    0x64df508:"memcpy", 0x64ee178:"_Unwind_Resume",
}.items():
    line, = [x for x in rela if x.startswith(f"{slot:016x} ")]
    print(line)
    if name[0].isdigit():
        assert "R_X86_64_RELATIVE" in line and line.endswith(" "+name)
    else:
        assert " "+name+"@" in line and ("JUMP_SLOT" if slot == 0x64ee178 else "GLOB_DAT") in line
plt = read(0x63f0a50, 6)
assert plt[:2] == b"\xff\x25" and dest(plt, 0x63f0a50, 2) == 0x64ee178
print("unwind PLT", plt.hex())


def build():
    with TemporaryDirectory(dir="work") as tmp:
        flags = ["rustc", "--edition=2024", "-O", "--crate-type=rlib", "-Ccodegen-units=16"]
        check_call(flags + [packet/"probe.rs"], cwd=tmp)
        check_call(["ar", "x", "libprobe.rlib"], cwd=tmp)
        return {p.name:p.read_bytes() for p in sorted(Path(tmp).glob("*.rcgu.o"))}


objects = build()
assert objects and objects == build()
print("two equal builds", len(objects), "objects")
units = [ELFFile(BytesIO(x)) for x in objects.values()]


def body(key):
    (unit, sec), = [(u,s) for u in units for s in u.iter_sections()
                    if s.name.startswith(".text.") and key in s.name]
    return unit, sec


def relocated(unit, sec):
    rel = unit.get_section_by_name(".rela"+sec.name)
    sym = unit.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        s = sym.get_symbol(r["r_info_sym"])
        section = unit.get_section(s["st_shndx"]) if isinstance(s["st_shndx"], int) else None
        yield r, s.name or section.name, section


def reject(actual, expected):
    assert actual == expected


def control(actual, expected):
    try:
        reject(actual, expected)
    except AssertionError:
        return
    raise ValueError("corruption accepted")


def compare(key, va, edges):
    u, sec = body(key)
    raw = sec.data()
    target = read(va, bounds[va])
    assert len(raw) == len(target)
    linked = bytearray(raw)
    print(key, hex(va), "raw equal", sum(a==b for a,b in zip(raw,target)), "/", len(raw))
    print("object", raw.hex())
    print("target", target.hex())
    refs = list(relocated(u, sec))
    for (r, symbol, data), (kind, hint, address) in zip(refs, edges, strict=True):
        off = r["r_offset"]
        assert r["r_info_type"] == kind and r["r_addend"] == -4 and hint in symbol
        assert raw[off:off+4] == bytes(4)
        linked[off:off+4] = pack("<i", address-va-off-4)
        print(hex(off), kind, symbol, hex(address))
        if address == 0x7d3dad:
            msg = data.data()
            assert msg == read(address, 19) == b"index out of bounds"
            assert target[0x11a:0x11f] == b"\xbe"+pack("<I", 2*len(msg)+1)
            print(msg, "encoded length 39")
            control(msg+b"x", read(address,20))
        if address == 0x648f368:
            (p, _, path), = relocated(u, data)
            assert (p["r_offset"], p["r_info_type"], p["r_addend"]) == (0,1,0)
            location = data.data()
            assert location == read(address,24) == pack("<QQII",0,94,2431,9)
            assert path.data()[:94] == read(0x44f0e9,94)
            print(location.hex(), path.data()[:94])
            control(location[:-1]+b"x", read(address,24))
    reject(linked, target)
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        control(linked, changed)
    print("all bytes equal at assigned addresses, single-bit controls", len(target))


compare("10insert_mut", 0x454e530, [
    (9,"4grow17",0x64eaea8), (4,"9wrap_copy",0x45789c0), (4,"9wrap_copy",0x45789c0),
    (2,".rodata.",0x7d3dad), (2,".data.rel.ro.",0x648f368), (9,"panic_fmt",0x64df6b8),
    (4,"probe..Row",0x4532890), (4,"_Unwind_Resume",0x63f0a50), (9,"panic_in_cleanup",0x64df4c0)])
compare("4grow17", 0x455f840, [(9,"8grow_one",0x64e6730),(9,"memmove",0x64df568),(9,"memcpy",0x64df508)])
compare("9wrap_copy", 0x45789c0, [(9,"memmove",0x64df568)]*9)
for key, va in [("probe..Row",0x4532890), ("8grow_one",0x43bc210)]:
    print("open callee", key, hex(va), "object bytes", len(body(key)[1].data()))
