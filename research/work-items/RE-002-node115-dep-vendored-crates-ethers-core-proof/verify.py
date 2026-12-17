"""Static comparison only. Run from the checkout root after build.sh."""
import csv
import hashlib
import io
import json
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
sha = lambda data: hashlib.sha256(data).hexdigest()
root = Path(__file__).resolve().parent.parent
sv = root / "RE-002-node115-thinlto-std-vendor-census/sv1"
for name, pin in [
    ("Cargo.lock", "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557"),
    ("Cargo.toml", "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27"),
]:
    assert sha((sv / name).read_bytes()) == pin
inv = json.loads((root / "RE-002-node115-vendor-inventory/inventory.json").read_text())
facts = json.loads((root / "RE-002-build-provenance/provenance-115.json").read_text())["facts"]
row, = [r for r in inv["vendored"] if r["directory"] == "ethers-core"]
assert row["source_files"] == ["src/utils/mod.rs"] and row["version_in_path"] is None
fact, = [f for f in facts if f["key"] == "crate.z_vendor_dir"
         and f["value"]["dir"] == "ethers-core"]
assert fact["value"]["version_in_path"] is None
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(node) == inv["target"]["sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
marker = b"z_vendor/ethers-core/"
assert node.count(marker) == 1 and node.index(marker) == int(fact["evidence"]["file_offset"], 16)
print("RE-002 #3929 node115", sha(node), "vendor", hex(node.index(marker)))
print("capstone", cs.__version__, "pyelftools", elftools.__version__)
driver = Path("work/eth-target/driver")
symbols = {}
for line in subprocess.check_output(["nm", "-CS", driver], text=True).splitlines():
    parts = line.split(maxsplit=3)
    if len(parts) == 4 and parts[2] in ("t", "T"):
        symbols[int(parts[0], 16)] = (int(parts[1], 16), parts[3])
base, = [a for a, (_, n) in symbols.items() if n == "ethers_core::utils::public_key_to_address"]
start = 0x16a22e0
assert symbols[base][0] == 426
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


class Image:
    def __init__(self, data):
        self.elf = ELFFile(io.BytesIO(data))
        self.data = data
        self.loads = [s for s in self.elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.rel = {}
        dyn = self.elf.get_section_by_name(".dynsym")
        rela = self.elf.get_section_by_name(".rela.dyn")
        assert rela["sh_entsize"] == 24
        for slot, info, addend in struct.iter_unpack("<QQq", rela.data()):
            if info == 8:
                self.rel[slot] = addend
            elif info & 0xffffffff == 6:
                self.rel[slot] = dyn.get_symbol(info >> 32).name

    def read(self, a, n):
        for s in self.loads:
            d = a - s["p_vaddr"]
            if 0 <= d <= s["p_filesz"] - n:
                p = s["p_offset"] + d
                return self.data[p:p+n]
        raise ValueError(hex(a))

    def location(self, a):
        n, line, col = struct.unpack("<QII", self.read(a+8, 16))
        return self.read(self.rel[a], n), line, col


target, built = Image(node), Image(driver.read_bytes())
eh = target.elf.get_section_by_name(".eh_frame")
cfi = CallFrameInfo(io.BytesIO(eh.data()), eh["sh_size"], eh["sh_addr"],
                    DWARFStructs(True, 32, 8), for_eh_frame=True)
with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}


def body(a):
    row = index[a]
    entry = cfi._parse_entry_at(int(row["fde_va"], 16) - eh["sh_addr"])
    assert entry["initial_location"] == a and entry["address_range"] == int(row["size"])
    assert a + entry["address_range"] == int(row["end_va"], 16)
    return target.read(a, entry["address_range"])


def rip(i):
    return i.address + i.size + i.disp


def normalize(code, addr):
    ins = {i.address: i for i in md.disasm(code, addr)}
    assert sum(i.size for i in ins.values()) == len(code) == 426
    refs = {}
    masked = bytearray(code)
    for a, i in ins.items():
        if any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands):
            assert i.mnemonic in ("lea", "call") and i.disp_size == 4
            pos = a - addr + i.disp_offset
            refs[pos] = rip(i)
            masked[pos:pos+4] = bytes(4)
    todo, seen = [addr], set()
    while todo:
        a = todo.pop()
        if a in seen:
            continue
        seen.add(a)
        i = ins[a]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp") and a-addr not in (0x175, 0x1a4):
            todo.append(a+i.size)
    assert seen == set(ins)
    return masked, refs, len(ins)


raw, other = body(start), built.read(base, 426)
left, tr, count = normalize(raw, start)
right, br, _ = normalize(other, base)
assert left == right and list(tr) == list(br) and len(tr) == 12
print("FDE", hex(start), "symbol", hex(base), "instructions", count)
print("raw equal positions", sum(x == y for x, y in zip(raw, other)), "/426; retained 378/378")
print("target", sha(raw), "rebuilt", sha(other), "masked", sha(left))
print("disp offsets targetVA rebuiltVA")
for p in tr:
    print(hex(p), hex(tr[p]), hex(br[p]))
calls = [0x2f33ed0, 0x5cda910, "memcpy", 0x5cdad40, 0x1680c30, 0x167bbb6]
names = ["to_encoded_point", "Hasher>::update", "memcpy", "Hasher>::finalize",
         "core::result::unwrap_failed", "core::panicking::assert_failed"]
t, b = list(tr.values()), list(br.values())
for k, dest, name in zip((0, 1, 2, 3, 7, 11), calls, names):
    assert target.rel[t[k]] == dest
    got = built.rel[b[k]]
    if isinstance(got, int):
        n, symbol = symbols[got]
        assert name in symbol
        print(name, hex(dest), hex(got), "sizes", len(body(dest)), n)
    else:
        assert got == dest
        print("dynamic", got)
for k, value in [(4, b"invalid tag"), (8, struct.pack("<Q", 64)),
                 (9, b"raw public key must be 64 bytes")]:
    assert target.read(t[k], len(value)) == built.read(b[k], len(value)) == value
    print("data", k, value)
for k, crate, version, suffix, row, col in [
    (6, "sec1", "0.7.3", "src/point.rs", 193, 37),
    (10, "ethers-core", "2.0.14", "src/utils/mod.rs", 406, 5),
]:
    path, line, column = target.location(t[k])
    src, l, c = built.location(b[k])
    assert path == f"{inv['build_root']}/z_vendor/{crate}/{suffix}".encode()
    assert src.endswith(f"/{crate}-{version}/{suffix}".encode())
    assert (line, column) == (l, c) == (row, col)
    print("location", path, line, column)
for image, table in ((target, t[5]), (built, b[5])):
    assert image.read(table, 24) == struct.pack("<QQQ", 0, 56, 8)
    assert table not in image.rel
fmt = built.rel[b[5]+24]
assert symbols[fmt] == (408, "<sec1::error::Error as core::fmt::Debug>::fmt")
assert target.rel[t[5]+24] == 0x16a1ba0
print("Debug table 0/56/8 method", hex(target.rel[t[5]+24]), hex(fmt),
      "sizes", len(body(target.rel[t[5]+24])), symbols[fmt][0])
slot = 0x64e1388
assert target.rel[slot] == start
for caller, sites in {
    0x1588540: [0x15885c2], 0x2a45950: [0x2a45bca, 0x2a45ec6],
    0x2aeaef0: [0x2aeb830], 0x2cb6500: [0x2cb6e50], 0x564a410: [0x564a4fa],
}.items():
    code = body(caller)
    found = [a for a, size, op, args in md.disasm_lite(code, caller)
             if op == "call" and size == 6 and code[a-caller:a-caller+2] == b"\xff\x15"
             and a+6+struct.unpack_from("<i", code, a-caller+2)[0] == slot]
    assert found == sites
    print("caller", hex(caller), len(code), *map(hex, found))
bad = bytearray(raw)
assert bad[0xba] == 64
bad[0xba] = 63
assert normalize(bad, start)[0] != right
print("rejected update length 64->63")
bad = bytearray(raw)
bad[next(iter(tr))] ^= 1
mask, refs, _ = normalize(bad, start)
assert mask == right and target.rel.get(next(iter(refs.values()))) != calls[0]
print("corrupt first disp32 survives mask, rejected by relocation")
