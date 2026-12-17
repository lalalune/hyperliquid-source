"""RE-002 #3929. Static node reads only. Run from repository root."""
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run without -O")
root = Path(__file__).resolve().parent.parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == digest
elf = ELFFile(io.BytesIO(data))
print("RE-002 #3929 node115", digest, "capstone", cs.__version__)
inventory = json.loads((root / "RE-002-node115-vendor-inventory/inventory.json").read_text())
facts = json.loads((root / "RE-002-build-provenance/provenance-115.json").read_text())["facts"]
crate = "jsonrpsee-core"
entry, = [x for x in inventory["vendored"] if x["directory"] == crate]
fact, = [x for x in facts if x["key"] == "crate.z_vendor_dir" and x["value"]["dir"] == crate]
assert entry["version_in_path"] is fact["value"]["version_in_path"] is None
paths = list(re.finditer(rb"z_vendor/jsonrpsee-core/(src/[a-z_/]+\.rs)", data))
assert len(paths) == fact["evidence"]["occurrences"] == 8
assert paths[0].start() == int(fact["evidence"]["file_offset"], 16)
assert sorted({m[1].decode() for m in paths}) == entry["source_files"]
assert b"z_forks/jsonrpsee-core/" not in data
print("paths", len(paths), hex(paths[0].start()), entry["source_files"])

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
def read(va, size):
    off, = elf.address_offsets(va, size)
    return data[off:off+size]

def frame(addr, length, record):
    # #115 .eh_frame pcrel sdata4 start followed by 32-bit range
    disp, size = struct.unpack("<iI", read(record+8, 8))
    assert record+8+disp == addr and size == length
    raw = read(addr, length)
    ins = {i.address: i for i in md.disasm(raw, addr)}
    assert sum(i.size for i in ins.values()) == length
    edges = 0
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            if addr <= dest < addr+length:
                assert dest in ins
                edges += 1
    print("FDE", hex(addr), length, "insns", len(ins), "internal branches", edges,
          hashlib.sha256(raw).hexdigest())
    return ins

caller = frame(0x2e3cb60, 8611, 0x11b3108)
append = frame(0x2f1cec0, 995, 0x11c00ac)
finish = frame(0x2f1d2b0, 679, 0x11c0100)
extend = frame(0x2e55800, 1346, 0x11b3a8c)
rels = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
        if r["r_info_type"] == 8 and r["r_info_sym"] == 0}

def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp

for ins, site, dest in [(caller, 0x2e3e8bb, append), (caller, 0x2e3e9e7, finish),
                        (append, 0x2f1cefb, extend)]:
    assert ins[site].mnemonic == "call"
    slot = rip(ins[site])
    assert rels[slot] == min(dest)
    print("call", hex(site), "RELATIVE", hex(slot), "->", hex(rels[slot]))

for ins, site, line, col in [(append, 0x2f1d1d1, 346, 19), (finish, 0x2f1d49b, 389, 62),
                             (finish, 0x2f1d4cc, 373, 59)]:
    loc = rip(ins[site])
    length, row, column = struct.unpack("<QII", read(loc+8, 16))
    assert (row, column) == (line, col)
    assert read(rels[loc], length) == (inventory["build_root"] + "/z_vendor/jsonrpsee-core/src/server/method_response.rs").encode()
    print("Location", hex(site), hex(loc), row, column)

def check_limit(i):
    if (i.mnemonic, i.op_str) != ("jbe", "0x2f1cf7b"):
        raise ValueError("unsigned inclusive limit branch changed")

check_limit(append[0x2f1cf08])
bad = bytearray(append[0x2f1cf08].bytes)
assert bad[0] == 0x76
bad[0] = 0x72
try:
    check_limit(next(md.disasm(bytes(bad), 0x2f1cf08)))
except ValueError as exc:
    print("control JBE->JB rejected:", exc)
else:
    raise AssertionError("accepted strict boundary")

for ins, checks in [(caller, {
    0x2e3e8ab: "lea rdi, [rsp + 0x50]", 0x2e3e8c1: "cmp dword ptr [rsp + 0x50], 2",
    0x2e3e8c6: "jne 0x2e3ead1", 0x2e3e946: "jmp 0x2e3e6de",
    0x2e3e971: "cmp qword ptr [rbx + 0x3f0], 2", 0x2e3e979: "jae 0x2e3e9ad"}),
    (append, {
    0x2f1ced4: "mov r12, qword ptr [rsi + 0x10]", 0x2f1ced8: "add r12, qword ptr [rdx + 0x20]",
    0x2f1cedc: "jb 0x2f1d1ce", 0x2f1cee2: "inc r12", 0x2f1cee5: "je 0x2f1d1ce",
    0x2f1cef1: "lea rdi, [rsi + 0x20]", 0x2f1cef5: "mov rsi, qword ptr [rbx + 0x28]",
    0x2f1cf01: "mov rax, qword ptr [r15 + 0x18]", 0x2f1cf05: "cmp r12, rax",
    0x2f1cf08: "jbe 0x2f1cf7b", 0x2f1cf4a: "mov ecx, 0x20", 0x2f1cf4f: "mov esi, 0xffff82f5",
    0x2f1cfcc: "mov byte ptr [rcx + rax], 0x2c", 0x2f1cfd7: "mov qword ptr [r14], 2"})]:
    for va, expected in checks.items():
        i = ins[va]
        assert i.mnemonic+" "+i.op_str == expected, (hex(va), i.op_str)
        print(hex(va), expected)
for va, literal in [(0x2f1cf22, b"\x16Exceeded max limit of "), (0x2f1cf39, b"The batch response was too large")]:
    addr = rip(append[va])
    assert read(addr, len(literal)) == literal
    print(hex(addr), literal)

if len(sys.argv) > 1:
    obj = ELFFile(io.BytesIO(Path(sys.argv[1]).read_bytes()))
    for name, body in [("append", append), ("finish", finish)]:
        section, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and
                    "BatchResponseBuilder6"+name+"17h" in s.name]
        raw = section.data()
        reloc = obj.get_section_by_name(".rela"+section.name)
        mask = set()
        for r in reloc.iter_relocations():
            assert r["r_info_type"] in (2, 4, 9, 41, 42)
            mask.update(range(r["r_offset"], r["r_offset"]+4))
        target = read(min(body), sum(i.size for i in body.values()))
        print(name, "target", len(target), "object", len(raw), "relocations", reloc.num_relocations(),
              "raw sha256", hashlib.sha256(raw).hexdigest())
        if name == "append":
            assert len(raw) == 1116
            decoded = {i.address: i for i in md.disasm(raw, 0)}
            for off in (0x34, 0x38, 0x3b, 0x3d, 0x41, 0x44, 0x78, 0x7c, 0x7f):
                print("object", hex(off), decoded[off].mnemonic, decoded[off].op_str)
            assert decoded[0x7f].mnemonic == "jbe"
            continue
        assert len(raw) == len(target)
        diff = {i for i, (a,b) in enumerate(zip(raw, target)) if a != b}
        print("finish raw equal", len(raw)-len(diff), "masked", len(mask), "outside", sorted(diff-mask))
        assert not diff-mask
print("PASS")
