"""Static caller replay. Run from the checkout root with Python 3.12."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
items = packet.parent
objects = Path("work/re002-blake3-expand/objects")
base = 0x36c6100
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(data):
    return sha256(data).hexdigest()


def section_bytes(section, va, size):
    offset = va - section["sh_addr"]
    assert 0 <= offset <= section["sh_size"] - size
    return section.data()[offset:offset + size]


def require_equal(actual, expected):
    if actual != expected:
        raise ValueError("comparison failed")


def reject(label, actual, expected):
    try:
        require_equal(actual, expected)
    except ValueError:
        print("rejected", label)
        return
    raise AssertionError(label)


raw = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(raw) == digest
print("RE-002 #3929 node115", digest)
elf = ELFFile(BytesIO(raw))
sec = elf.get_section_by_name
text = sec(".text")
code = text.data()


def body(va, size):
    pos = va - text["sh_addr"]
    assert 0 <= pos <= len(code) - size
    return code[pos:pos + size]


inventory = json.loads((items / "RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((items / "RE-002-build-provenance/provenance-115.json").read_text())
assert inventory["target"]["sha256"] == prov["sha256"] == digest
vendor, = [v for v in inventory["vendored"] if v["directory"] == "blake3"]
fact, = [f for f in prov["facts"] if f["key"] == "crate.z_vendor_dir"
         and f["value"]["dir"] == "blake3"]
assert vendor["version_in_path"] is fact["value"]["version_in_path"] is None
paths = list(re.finditer(rb"z_vendor/blake3/(src/\w+\.rs)", raw))
assert sorted(m[1].decode() for m in paths) == vendor["source_files"]
assert len(paths) == fact["evidence"]["occurrences"] == 7
assert paths[0].start() == int(fact["evidence"]["file_offset"], 16)
assert b"z_forks/blake3/" not in raw
print("vendor paths", *(hex(m.start()) for m in paths))

objpath, = sorted(objects.glob("expand.expand.*.rcgu.o"))
obj = ELFFile(BytesIO(objpath.read_bytes()))
fn, = [s for s in obj.iter_sections() if s.name.startswith(".text._ZN6expand6expand17")]
source = fn.data()
assert len(source) == 398
target = body(base, len(source))
# Decode the indexed pcrel sdata4 FDE, including its LSDA pointer.
fde = 0x11efe74
length, cie, start, size, aug, delta = struct.unpack(
    "<IIiIBi", section_bytes(sec(".eh_frame"), fde, 21))
assert (length, fde + 4 - cie, fde + 8 + start, size, aug) == (
    56, 0x103d604, base, len(source), 4)
lsda = fde + 17 + delta
table = obj.get_section_by_name(".gcc_except_table" + fn.name[5:]).data()
assert len(table) == 32 and lsda == 0x2bafd8
require_equal(table, section_bytes(sec(".gcc_except_table"), lsda, len(table)))
print("FDE", hex(fde), hex(base), hex(base + size), "LSDA", hex(lsda), table.hex())

# Resolve BLAKE3 by the previous source-linked records, independently of caller operands.
symbols = {}
for kind in ["rust", "update"]:
    prior = items / f"RE-002-node115-blake3-{kind}-link"
    report = json.loads((prior / "linked-comparison.json").read_text())
    assert report["target_sha256"] == digest
    linked = (prior / "linked-code.bin").read_bytes()
    for row in report["records"]:
        va = int(row["id"].split("-")[-1], 16)
        if va not in (0x160bee0, 0x160b3a0, 0x160ab60, 0x1609f60, 0x1609e70):
            continue
        data = linked[row["offset"]:row["offset"] + row["length"]]
        assert sha(data) == row["sha256"] and data == body(va, row["length"])
        symbols[row["symbol"].split("17h")[0]] = va
assert symbols["_ZN6blake312OutputReader14fill_one_block"] == 0x1609e70
assert symbols["_ZN6blake312OutputReader4fill"] == 0x1609f60
assert sha(body(0x635de30, 165)) == "714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61"
symbols["_rjem_sdallocx"] = 0x635de30
got = sec(".got")
slots = {}
for name in [".rela.dyn", ".rela.plt"]:
    for r in sec(name).iter_relocations():
        addr = r["r_offset"]
        if r["r_info_type"] == 8 and got["sh_addr"] <= addr < got["sh_addr"] + got["sh_size"]:
            if r["r_addend"] in symbols.values():
                slots[r["r_addend"]] = addr
        elif r["r_info_type"] == 6 or (r["r_info_type"] == 7 and
                sec(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"):
            slots[sec(".dynsym").get_symbol(r["r_info_sym"]).name] = addr
plt = 0x63f0a50
jump = section_bytes(sec(".plt"), plt, 6)
assert jump[:2] == b"\xff\x25" and plt + 6 + struct.unpack_from("<i", jump, 2)[0] == slots["_Unwind_Resume"]

constants = {}
for path in sorted(objects.glob("expand.blake3-*.rcgu.o")):
    unit = ELFFile(BytesIO(path.read_bytes()))
    for sym in unit.get_section_by_name(".symtab").iter_symbols():
        if sym.name.startswith("anon.") and sym["st_size"] == 32:
            constants[sym.name] = section_bytes(unit.get_section(sym["st_shndx"]), sym["st_value"], 32)

candidate = bytearray(source)
fields = obj.get_section_by_name(".rela" + fn.name)
assert fields.num_relocations() == 11
for rel in fields.iter_relocations():
    off, kind, add = rel["r_offset"], rel["r_info_type"], rel["r_addend"]
    name = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"]).name
    name = name.split("17h")[0]
    if kind == 2:
        dest = 0x457ae0
        require_equal(constants[name], section_bytes(sec(".rodata"), dest, 32))
        name = "IV"
    elif kind == 4:
        dest = plt if name == "_Unwind_Resume" else symbols[name]
    else:
        assert kind == 9
        dest = slots[symbols.get(name, name)]
    struct.pack_into("<i", candidate, off, dest + add - (base + off))
    print(hex(off), kind, name, add, hex(dest), hex(symbols[name]) if name in symbols else "-")

require_equal(candidate, target)
print("unlinked", sha(source), sum(a == b for a, b in zip(source, target)), "linked", sha(candidate), size)
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
insns = list(decoder.disasm(target, base))
assert sum(i.size for i in insns) == size
starts = {i.address for i in insns}
for i in insns:
    if i.mnemonic.startswith("j"):
        assert int(i.op_str, 16) in starts
    if i.mnemonic.startswith("j") or i.mnemonic in ("call", "ret"):
        print(f"{i.address:#x} {i.mnemonic} {i.op_str}".rstrip())
assert {base + 0x155, base + 0x15a} <= starts
assert target[0x114:0x119] == bytes.fromhex("ba00080000")
bad = candidate.copy()
bad[0x116] ^= 1
reject("fill size 2304", bad, target)
slot = base + 0x11f + struct.unpack_from("<i", candidate, 0x11b)[0]
assert slot == 0x64e1978
entry, = [r for r in sec(".rela.dyn").iter_relocations() if r["r_offset"] == slot]
assert entry["r_info_type"] == 8
expected = symbols["_ZN6blake312OutputReader4fill"]
require_equal(entry["r_addend"], expected)
reject("fill_one_block substituted as GOT addend", symbols["_ZN6blake312OutputReader14fill_one_block"], expected)
