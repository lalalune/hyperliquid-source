"""RE-002 #3929. Static ELF checks only. Run from repo root with assertions on."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires assertions")
here = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
pins = {
    "0.4.0": "ebc88fc67028ae3db0c853baa36269d398d5f45b6982f95549ff5def78c935cd",
    "0.5.0": "4a143eada6a1ec4aefa5049037a26a6d597bfd64f8c026d07b77133e02b7dd0b",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rebuild():
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    sources = []
    for ver, checksum in pins.items():
        name = "impl-serde-" + ver
        path = Path("work", name + ".crate")
        assert sha(path.read_bytes()) == checksum
        with tarfile.open(path) as archive:
            src = archive.extractfile(name + "/src/serialize.rs").read()
        print(name, checksum, "serialize.rs", sha(src))
        sources.append(src)
    assert sources[0] == sources[1]
    lines = src.decode().splitlines(keepends=True)
    # Preserve line numbers for decoder diagnostics.
    code = "".join(line if 65 <= n <= 78 or 108 <= n <= 139 else "\n"
                   for n, line in enumerate(lines, 1))
    code = code.replace("fn from_hex_raw", "pub fn from_hex_raw")
    code += "use std::fmt;\n" + "".join(lines[177:194])
    code += "pub struct Visitor<'a> { len: ExpectedLen<'a> }\nimpl Visitor<'_> {\n"
    code += "".join(lines[255:258]).replace("fn expecting", "pub fn expecting") + "}\n"
    result = {}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp, "probe.rs")
        path.write_text(code)
        for check in ("yes", "no"):
            obj = path.with_suffix(".o")
            subprocess.run(["rustc", "+1.95.0", "-O", "-C", "overflow-checks=" + check,
                            "--crate-type=lib", "--emit=obj", str(path), "-o", str(obj)], check=True)
            with obj.open("rb") as f:
                elf = ELFFile(f)
                for sec in elf.iter_sections():
                    if not sec.name.startswith(".rela.text."):
                        continue
                    key = next(k for k in ("expecting", "ExpectedLen", "from_hex_raw") if k in sec.name)
                    body = elf.get_section(sec["sh_info"]).data()
                    if check == "no":
                        if key == "from_hex_raw":
                            print("unchecked decoder", len(body), sha(body))
                            assert len(body) != 496
                        continue
                    refs = []
                    for rel in sec.iter_relocations():
                        sym = elf.get_section(sec["sh_link"]).get_symbol(rel["r_info_sym"])
                        off = rel["r_offset"]
                        assert rel["r_addend"] == -4 and body[off:off+4] == bytes(4)
                        name = sym.name
                        if rel["r_info_type"] == 2:
                            data = elf.get_section(sym["st_shndx"]).data()
                            at = sym["st_value"]
                            if key == "from_hex_raw":
                                name = list(struct.unpack_from("<II", data, at + 16))
                            else:
                                name = data[at:at+sym["st_size"]].hex()
                        refs.append([off, rel["r_info_type"], name])
                    result[key] = [len(body), sha(body), refs]
    return result


print("RE-002 #3929 node #115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
ref = json.loads((here / "reference.json").read_text())
if sys.argv[1:] == ["--build"]:
    assert rebuild() == ref
    print("reference rebuild OK")
else:
    assert not sys.argv[1:]

with open("artifacts/node/115/hl-node", "rb") as f:
    image = f.read()
    assert sha(image) == digest
    elf = ELFFile(f)
    sections = {s.name: (s["sh_addr"], s["sh_offset"], s["sh_size"]) for s in elf.iter_sections()}
    rels = {a: v for a, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
            if kind == 8}


def read(addr, size, section=".text"):
    va, off, length = sections[section]
    assert va <= addr <= addr + size <= va + length
    pos = addr - va + off
    return image[pos:pos + size]


frames = {}
with open("work/index/node-115-fde.tsv") as f:
    next(f)
    for row in f:
        start, end, _, section, fde, cie, *_ = row.split()
        if section == ".text":
            frames[int(start, 16)] = (int(end, 16), int(fde, 16), int(cie, 16))


def frame(a):
    end, fde, cie = frames[a]
    _, back, delta, size = struct.unpack("<IIiI", read(fde, 16, ".eh_frame"))
    assert fde + 4 - back == cie and fde + 8 + delta == a and a + size == end
    return read(a, size)


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def edges(a, body):
    ins = {i.address: i for i in md.disasm(body, a)}
    assert sum(i.size for i in ins.values()) == len(body)
    out = {}
    for pc, i in ins.items():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in ins
        if "rip" in i.op_str:
            assert i.disp_size == 4
            out[pc - a + i.disp_offset] = (9 if i.mnemonic != "lea" else 2, pc + i.size + i.disp)
        elif i.mnemonic == "call":
            assert i.imm_size == 4
            out[pc - a + i.imm_offset] = (4, i.operands[0].imm)
    return out


def compare(a, body, expected, fields):
    actual = edges(a, body)
    assert [(k, t) for k, (t, _) in actual.items()] == fields
    norm = bytearray(body)
    raw = len(norm)
    for k in actual:
        raw -= sum(x != 0 for x in norm[k:k+4])
        norm[k:k+4] = bytes(4)
    assert sha(norm) == expected, hex(a)
    return [v for _, v in actual.values()], raw


def location(addr, coord):
    size, line, col = struct.unpack("<QII", read(addr + 8, 16, ".data.rel.ro"))
    path = read(rels[addr], size, ".rodata")
    suffix = b"/iter/adapters/enumerate.rs" if coord == [82, 9] else b"/z_vendor/impl-serde/src/serialize.rs"
    assert path.endswith(suffix) and [line, col] == coord


got = {0x64e0920: 0x2eabed0, 0x64df6f0: 0x1680500, 0x64df6c8: 0x1689420,
       0x64df520: 0x1681da0, 0x64df620: 0x1680cbf, 0x64df870: 0x1681dc0, 0x64e0bd0: 0x2eabce0}
for slot, dest in got.items():
    read(slot, 8, ".got")
    assert rels[slot] == dest
    print("RELATIVE", hex(slot), "->", hex(dest))


def source(a, key, slots, corrupt=None):
    n, expected, refs = ref[key]
    body = frame(a)
    if corrupt is not None:
        body = corrupt
    assert len(body) == n
    targets, raw = compare(a, body, expected, [(k, t) for k, t, _ in refs])
    assert targets == slots, "operand destination"
    for (_, kind, value), addr in zip(refs, targets):
        if kind == 2:
            if isinstance(value, list):
                location(addr, value)
            else:
                assert read(addr, len(value)//2, ".rodata").hex() == value
    print(key, hex(a), f"raw={raw}/{n}", "operands", *map(hex, targets))


source(0x2eabce0, "from_hex_raw", [0x6460b90, 0x64df520, 0x6460b78, 0x64df620, 0x6460b60, 0x64df520])
source(0x2eabed0, "ExpectedLen", [0x64df6c8, 0x431b69, 0x64df6f0, 0x64df6c8, 0x430ab4, 0x64df6f0])
prior = here.parent / "RE-002-node115-zforks-wave3-byte-matches"
record = next(r for r in json.loads((prior / "records.json").read_text())["records"] if r["start"] == 0x15121b0)
offset = record["source_offset"]
original = (prior / "bodies.bin").read_bytes()[offset:offset+264]
assert sha(original) == record["source_body_sha256"]
fields = [(r["offset"], r["kind"]) for r in record["relocations"]]
assert all(r["width"] == 4 and r["addend"] == -4 and original[k:k+4] == bytes(4)
           for (k, _), r in zip(fields, record["relocations"]))

# (264-byte visitor, 288-byte visitor, error vtable, method, first Location)
groups = [
    (0x15121b0, 0x15122c0, 0x63fbda0, 0x15009a0, 0x63fc6a8),
    (0x26fa2a0, 0x26fa180, 0x64366f0, 0x26a1990, 0x6437948),
    (0x3fbc280, 0x3fbc160, 0x647afe0, 0x3f14650, 0x647dd88),
    (0x4ef71b0, 0x4ef72c0, 0x649d520, 0x4e39690, 0x649e9e8),
]
errors = {
    0x15121b0: (0x15b0f40, 0x159ab60), 0x15122c0: (0x14a9800, 0x14a1910),
    0x26fa2a0: (0x2e31da0, 0x2cf1300), 0x26fa180: (0x18bddf0, 0x17fbb40),
    0x3fbc280: (0x46f3660, 0x45a8f80), 0x3fbc160: (0x30462d0, 0x2f7fe90),
    0x4ef71b0: (0x4fb3ec0, 0x4eff9e0), 0x4ef72c0: (0x4891dd0, 0x47d2d20),
}
calls = set()
for short, long, table, method, loc in groups:
    assert struct.unpack("<QQQ", read(table, 24, ".data.rel.ro")) == (0, 24, 8)
    assert all(table + i not in rels for i in (0, 8, 16)) and rels[table + 24] == method
    source(method, "expecting", [0x64e0920, 0x43e1d1, 0x64df6f0])
    for i, coord in enumerate(([265, 45], [266, 52], [266, 77])):
        location(loc + 24*i, coord)
    for a in (short, long):
        body = frame(a)
        if a == short:
            targets, raw = compare(a, body, sha(original), fields)
            label = f"raw={raw}/264"
            site = a + 135
        else:
            assert len(body) == 288
            refs = edges(a, body)
            assert list(refs) == [154, 203, 219, 236, 252, 258, 265, 271, 278, 284]
            targets = [v for _, v in refs.values()]
            label = "288 edges only"
            site = a + 152
        calls.add(site)
        custom, invalid = errors[a]
        frame(custom)
        frame(invalid)
        assert targets == [0x64e0bd0, custom, table, invalid, loc+24, 0x64df870,
                           loc+48, 0x64df870, loc, 0x64df870]
        print(hex(a), label, "call", hex(site), "error edges", hex(custom), hex(invalid),
              "table", hex(table), "locations", hex(loc))

va, off, length = sections[".text"]
hits = {va + m.start() for m in re.finditer(rb"\xff[\x15\x25]", image[off:off+length])
        if va + m.end() + 4 + struct.unpack_from("<i", image, off + m.end())[0] == 0x64e0bd0}
assert hits == calls
print("GOT ff15/ff25 xrefs", len(hits))

# Perturb copies after authentication. Keep instruction lengths and CFG boundaries intact.
bad = bytearray(frame(0x26a1990))
struct.pack_into("<i", bad, 12, 0x64e0bd0 - (0x26a1990 + 16))
try:
    source(0x26a1990, "expecting", [0x64e0920, 0x43e1d1, 0x64df6f0], bad)
except AssertionError as exc:
    assert str(exc) == "operand destination"
    print("REJECT redirected formatter GOT 0x64e0920 -> 0x64e0bd0 after normalized hash passed")
else:
    raise AssertionError("accepted wrong formatter")
bad = bytearray(frame(0x26fa2a0))
assert bad[15] == 0x74
bad[15] = 0x75
try:
    compare(0x26fa2a0, bad, sha(original), fields)
except AssertionError as exc:
    assert str(exc) == "0x26fa2a0"
    print("REJECT inverted prefix branch 74 -> 75 at 0x26fa2af")
else:
    raise AssertionError("accepted inverted prefix")
