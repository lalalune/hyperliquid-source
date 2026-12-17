"""Static comparison only. Run from repository root after build.sh."""
import hashlib
import json
import re
import struct
import subprocess
from pathlib import Path

import capstone as cs
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")
target = Path("artifacts/node/115/hl-node")
probe = Path("work/alloy-trie-115-probe/target/release/hl_at_probe")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda data: hashlib.sha256(data).hexdigest()
raw = target.read_bytes()
assert sha(raw) == digest
print("RE-002 #3929 node115", digest)
files = re.findall(rb"z_vendor/alloy-trie/([a-z_/]+\.rs)", raw)
assert len(files) == 30 and len(set(files)) == 6
assert raw.index(b"z_vendor/alloy-trie/") == 0x433bf3
print("paths", *(f"{f.decode()}={files.count(f)}" for f in sorted(set(files))))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


class Image:
    def __init__(self, path):
        self.elf = ELFFile(path.open("rb"))
        self.sections = {}
        for name in (".text", ".rodata", ".data.rel.ro"):
            section = self.elf.get_section_by_name(name)
            self.sections[name] = section["sh_addr"], section.data()
        self.rel = {r["r_offset"]: r["r_addend"] for r in
                    self.elf.get_section_by_name(".rela.dyn").iter_relocations()
                    if r["r_info_type"] == 8}
        self.plt = subprocess.check_output(["objdump", "-d", "-j", ".plt", path], text=True)

    def read(self, addr, n, section=".text"):
        start, data = self.sections[section]
        off = addr - start
        assert 0 <= off <= len(data) - n
        return data[off:off+n]


node, built = Image(target), Image(probe)
symbols = {}
for row in subprocess.check_output(["nm", "-SC", probe], text=True).splitlines():
    parts = row.split(maxsplit=3)
    if len(parts) == 4 and parts[2] in ("T", "t"):
        symbols[int(parts[0], 16)] = (int(parts[1], 16), parts[3])
catalogue = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())
labels = {w["start"]: w["label"] for w in catalogue["windows"]}
del catalogue
start = 0x1449600
dwarf = node.elf.get_dwarf_info()
eh = dwarf.eh_frame_sec
cfi = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
index = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    a, e, _, _, f, *_ = line.split()
    index[int(a, 16)] = int(e, 16), int(f, 16)


def body(a):
    end, fde = index[a]
    hdr = cfi._parse_entry_at(fde - eh.address).header
    assert hdr.initial_location == a and hdr.address_range == end - a
    return node.read(a, end-a)


def decode(data, a):
    ins = {i.address: i for i in md.disasm(data, a)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def rip(i):
    assert any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
               for o in i.operands)
    return i.address + i.size + i.disp


def direct(i):
    assert i.mnemonic == "call" and i.operands[0].type == cs.x86.X86_OP_IMM
    return i.operands[0].imm


caller = decode(body(0x5bcf8c0), 0x5bcf8c0)[0x5bcfbd9]
assert caller.mnemonic == "call" and rip(caller) == 0x64dfb60
assert node.rel[rip(caller)] == 0x144a970
print("5bcfbd9 via RELATIVE 64dfb60 -> 144a970")

for a, edges in {
    0x144a970: [(0x144aa02, 0x144b500)],
    0x144b500: [(0x144b560, start), (0x144bb02, 0x1447070), (0x144bb3d, 0x1441a60)],
    0x1447070: [(0x14471c2, 0x1441bc0)],
    0x1441a60: [(0x1441a9b, 0x1441bc0)],
}.items():
    ins = decode(body(a), a)
    for pc, dest in edges:
        assert direct(ins[pc]) == dest
        print(f"FDE {a:x} call {pc:x} -> {dest:x}")
    if a == 0x144b500:
        assert ins[0x144bb07].op_str == "r15, 0x40"
        assert ins[0x144bb0e].mnemonic == "jne" and ins[0x144bb0e].operands[0].imm == 0x144b6c0
    if a == 0x1447070:
        for i in ins.values():
            if i.mnemonic == "lea" and "rip" in i.op_str and rip(i) in node.rel:
                slot = rip(i)
                n, line, col = struct.unpack("<QII", node.read(slot+8, 16, ".data.rel.ro"))
                if (line, col) == (146, 9):
                    path = node.read(node.rel[slot], n, ".rodata")
                    assert path.endswith(b"z_vendor/alloy-trie/src/hash_builder/mod.rs")
                    print(f"Location {slot:x} -> {node.rel[slot]:x} hash_builder/mod.rs:146:9")
                    break
        else:
            raise AssertionError("missing add_leaf Location")
root, = [a for a, (_, name) in symbols.items() if name.endswith("::storage_root_unhashed")]
root_size = symbols[root][0]
build_root = decode(built.read(root, root_size), root)
base = direct(build_root[root+0x60])
size, name = symbols[base]
assert "SpecFromIter" in name and size == len(body(start)) == 1876
print("storage_root_unhashed target/build", len(body(0x144b500)), root_size)
print("update target/build", len(body(0x1441bc0)),
      [n for n, s in symbols.values() if "HashBuilder" in s and s.endswith("::update")])
source = built.read(base, size)
expected = {
    0x144b140: "dying_next", 0x144d070: "do_reserve_and_handle",
    0x633a380: "KECCAK_ASM_SHA3_absorb", 0x633a460: "KECCAK_ASM_SHA3_squeeze",
    0x6355830: "_rjem_malloc", 0x635de30: "_rjem_sdallocx",
    0x141e264: "handle_error", 0x1680cab: "panic_in_cleanup",
    0x63f0a50: "_Unwind_Resume",
}


def compare(data, corrupt_zero=False, log=False):
    left, right = decode(data, start), decode(source, base)
    masks, seen, branches = [], set(), 0
    for a, i in left.items():
        off = a - start
        j = right[base+off]
        assert (i.mnemonic, i.size) == (j.mnemonic, j.size), "opcode"
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            assert i.operands[0].imm in left
            branches += 1
        if i.mnemonic == "call":
            if i.imm_size:
                x, y = direct(i), direct(j)
                pos = i.imm_offset
                assert i.imm_size == j.imm_size == 4 and pos == j.imm_offset
            else:
                x, y = node.rel[rip(i)], built.rel[rip(j)]
                pos = i.disp_offset
                assert i.disp_size == j.disp_size == 4 and pos == j.disp_offset
            role = expected[x]
            if role == "_Unwind_Resume":
                for img, dest in ((node, x), (built, y)):
                    assert f"{dest:x} <{role}@plt>:" in img.plt
            else:
                assert role in labels[x] and role in symbols[y][1]
            seen.add(x)
        elif "rip" in i.op_str:
            assert i.mnemonic == "movdqu"
            x, y = rip(i), rip(j)
            value = bytearray(node.read(x, 16, ".rodata"))
            if corrupt_zero:
                value[0] ^= 1
            assert value == built.read(y, 16, ".rodata") == bytes(16), "zero literal"
            role, pos = "zero16", i.disp_offset
            assert i.disp_size == j.disp_size == 4 and pos == j.disp_offset
        else:
            assert i.bytes == j.bytes, "fixed bytes"
            continue
        masks.append(off+pos)
        assert i.bytes[:pos] == j.bytes[:pos] and i.bytes[pos+4:] == j.bytes[pos+4:]
        if log:
            print(f"+{off+pos:03x}/4 {x:x} {y:x} {role}")
    assert seen == expected.keys() and len(masks) == 22
    if log:
        print("sha256 target", sha(data), "build", sha(source))
        print("size", size, "instructions", len(left), "local branches", branches,
              "raw equal", sum(a == b for a, b in zip(data, source)),
              "unmasked", size-4*len(masks))


data = body(start)
compare(data, log=True)
bad = bytearray(data)
bad[0x14496ba-start+1] ^= 1  # near JE -> JNE
for candidate, zero, reason in [(bad, False, "opcode"), (data, True, "zero literal")]:
    try:
        compare(candidate, zero)
    except AssertionError as err:
        assert str(err) == reason
        print("rejected", reason)
    else:
        raise AssertionError("corruption accepted")
