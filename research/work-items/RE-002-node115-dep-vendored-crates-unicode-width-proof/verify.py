"""Static RE-002 replay. Run from repository root with assertions enabled."""
import csv
import hashlib
import io
import json
import re
import struct
from collections import defaultdict
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

root = Path("research/work-items")
build = root / "RE-002-clap-width-013"
prior = root / "RE-002-i3929-p01-clap-parser-help"
width = root / "RE-002-node115-unicode-width-link"
start = 0x1648200
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def only(values):
    value, = values
    return value


data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(data) == digest
elf = ELFFile(io.BytesIO(data))
print("node", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
for name in ("lib.rs", "tables.rs"):
    path = f"z_vendor/unicode-width/src/{name}".encode()
    assert data.count(path) == 1
    print("file offset", hex(data.index(path)), path.decode())
segments = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]


def read(va, size):
    seg = only(s for s in segments if s["p_vaddr"] <= va and
               va + size <= s["p_vaddr"] + s["p_filesz"])
    off = va - seg["p_vaddr"] + seg["p_offset"]
    return data[off:off + size]


with open("work/index/node-115-fde.tsv") as fh:
    idx = only(r for r in csv.DictReader(fh, delimiter="\t") if int(r["start_va"], 16) == start)
dw = elf.get_dwarf_info()
eh = dw.eh_frame_sec
frame = CallFrameInfo(eh.stream, eh.size, eh.address, dw.structs, for_eh_frame=True)
fde = frame._parse_entry_at(int(idx["fde_va"], 16) - eh.address)
size = fde["address_range"]
assert fde["initial_location"] == start and start + size == int(idx["end_va"], 16)
assert fde.lsda_pointer == int(idx["lsda_va"], 16)
print("FDE", idx["fde_va"], hex(start), size, "LSDA", idx["lsda_va"])

windows = {w["start"]: w for w in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]}
reg = windows[start]
old = only(r for r in json.loads((prior / "census.json").read_bytes())["records"] if r["id"] == reg["id"])
records = (build / "records.json").read_bytes()
assert sha(records) == "5ca831cbcdf6e4007ec543e18c46ee8a7f60b818b9d2f3719ec201b1cfb9a951"
rows = json.loads(records)["records"]
case = only(r for r in rows if r["start"] == start)
bodies = (build / "bodies.bin").read_bytes()
assert sha(bodies) == "ae1ed2bcc069334619472e53110e4c8226ef84e50c61c771e0e576c041d257cf"


def body(blob, row):
    pos = row["source_offset"]
    result = blob[pos:pos + row["end"] - row["start"]]
    assert sha(result) == row["source_body_sha256"]
    return result


source = body(bodies, case)
assert source == body((prior / "bodies.bin").read_bytes(), old)
assert len(source) == size and case["symbol"] == old["source_symbol"]
fields = case["relocations"]
assert [{k: r[k] for k in ("offset", "kind", "addend")} | {"width": 4}
        for r in fields] == old["relocations"]
print(reg["id"], case["symbol"], sha(source))
print("object", source.hex())


def key(r):
    return r["symbol"], r["kind"], r["addend"]


# Do not consume recorded target addresses or the held-out caller's operands.
wanted = set(map(key, fields))
peers = defaultdict(list)
for row in rows:
    base = row["start"]
    if base == start:
        continue
    assert row["end"] <= start or base >= start + size
    obj = body(bodies, row)
    native = read(base, len(obj))
    assert sha(native) == row["target_body_sha256"]
    for r in row["relocations"]:
        off = r["offset"]
        if key(r) in wanted:
            assert obj[off:off+4] == bytes(4)
            dest = base + off + struct.unpack_from("<i", native, off)[0] - r["addend"]
            peers[key(r)].append((base + off, dest))

dyn = elf.get_section_by_name(".dynsym")
relas = {}
for section in (".rela.dyn", ".rela.plt"):
    for addr, info, add in struct.iter_unpack("<QQq", elf.get_section_by_name(section).data()):
        relas[addr] = (info & 0xffffffff, info >> 32, add)


def imported(slot, kind, name):
    typ, sym, add = relas[slot]
    assert typ == kind and add == 0 and dyn.get_symbol(sym).name == name


def stem(name):
    return re.sub(r"17h[0-9a-f]{16}E$", "", name.removeprefix(".text."))


def check_helper(sym, kind, dest):
    if sym == "memcpy":
        imported(dest, 6, sym)
        return "GLOB_DAT"
    if sym == "_Unwind_Resume":
        stub = read(dest, 6)
        assert stub[:2] == b"\xff\x25"
        imported(dest + 6 + struct.unpack_from("<i", stub, 2)[0], 7, sym)
        return "PLT/JUMP_SLOT"
    if sym.startswith(".Lanon"):
        assert read(dest, 2) == bytes.fromhex("c000")
        return "format c000"
    target = dest
    if kind == 9:
        typ, index, target = relas[dest]
        assert (typ, index) == (8, 0)
    win = windows[target]
    assert win["raw_equal"] and stem(win["label"].split()[-1]) == stem(sym)
    helper = read(target, win["bytes"])
    assert sha(helper) == win["target_body_sha256"]
    if "unicode_width" in sym:
        assert helper == (width / "linked-code.bin").read_bytes()
        got = elf.get_section_by_name(".got")
        assert only(a for a, rel in relas.items() if rel == (8, 0, target)
                    and got["sh_addr"] <= a < got["sh_addr"] + got["sh_size"]) == dest
    return f"{target:#x} {len(helper)}B {sha(helper)}"


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
instructions = list(md.disasm(source, start))
assert sum(i.size for i in instructions) == size
by_end = {i.address + i.size: i for i in instructions}
pieces = []
cursor = 0
seen = set()
for r in fields:
    sym, kind, add = key(r)
    off = r["offset"]
    assert add == -4 and off >= cursor and source[off:off+4] == bytes(4)
    ins = by_end[start + off + 4]
    assert (ins.mnemonic, ins.imm_size, ins.disp_size) == {
        2: ("lea", 0, 4), 4: ("call", 4, 0), 9: ("call", 0, 4)}[kind]
    refs = peers[key(r)]
    dest = only({d for _, d in refs})
    if sym not in seen:
        print(sym, "peer", hex(refs[0][0]), "n", len(refs), "binding", check_helper(sym, kind, dest))
        seen.add(sym)
    encoded = struct.pack("<i", dest + add - (start + off))
    print(f"+{off} R_X86_64_{ {2:'PC32',4:'PLT32',9:'GOTPCREL'}[kind]} {add} {dest:#x} {encoded.hex()}")
    pieces.extend((source[cursor:off], encoded))
    cursor = off + 4
expected = b"".join(pieces + [source[cursor:]])
actual = read(start, size)


def differences(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


diff = differences(source, actual)
assert diff == case["raw_difference_offsets"] and len(diff) == 60
assert sha(actual) == reg["target_body_sha256"]
assert reg["raw_difference_offsets"] == ([] if reg["raw_equal"] else diff)
assert not differences(expected, actual)
print("unplaced", size-len(diff), "placed", size, "of", size, "sha256", sha(expected))
for i in md.disasm(expected, start):
    if 0x1648268 <= i.address <= 0x16482ad:
        print(hex(i.address), i.mnemonic, i.op_str)
for name, off in (("width GOT displacement", 108), ("unsigned branch", 119)):
    damaged = bytearray(actual)
    damaged[off] ^= 1
    assert differences(expected, damaged) == [off]
    print("rejected", name, hex(start + off))
