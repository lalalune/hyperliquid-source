"""RE-001 foundation 29. Run from repository root, with assertions enabled."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

BASE = "a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277"
SRC = Path("src/node115-recursive-directory-create/lib.rs")
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #115", SHA, "base", BASE)
print("capstone", cs.__version__, "pyelftools", elftools.__version__)
stream = TARGET.open("rb")
if not (hashlib.sha256(stream.read()).hexdigest() == SHA):
    raise AssertionError()
elf = ELFFile(stream)
frame = elf.get_section_by_name(".eh_frame")
origin = frame["sh_addr"]
cfi = CallFrameInfo(io.BytesIO(frame.data()), frame.data_size, origin,
                    DWARFStructs(True, 32, 8), True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    stream.seek(next(elf.address_offsets(va, size)))
    return stream.read(size)


ins = {}
for fde, start, end in [
    (0x13ccc08, 0x5c8f4c0, 0x5c902df),
    (0xfe3448, 0x5cab560, 0x5cab971),
    (0xfe1ffc, 0x5c8e8c0, 0x5c8eb16),
    (0xfe1fd8, 0x5c8e790, 0x5c8e8b3),
    (0xfe28a4, 0x5ca1930, 0x5ca19b9),
]:
    h = cfi._parse_entry_at(fde - origin).header
    if not ((h.initial_location, h.address_range) == (start, end - start)):
        raise AssertionError()
    body = {i.address: i for i in md.disasm(read(start, end-start), start)}
    if not (sum(i.size for i in body.values()) == end-start):
        raise AssertionError()
    for i in body.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            if not (i.operands[0].imm in body):
                raise AssertionError()
    ins.update(body)
    print(f"FDE {fde:x} [{start:x},{end:x}) {len(body)} instructions")

slots = {0x64e0938: 0x5cab560, 0x64e09b0: 0x5c8e8c0, 0x64ec690: "mkdir"}
rela = elf.get_section_by_name(".rela.dyn")
symbols = elf.get_section(rela["sh_link"])
found = {}
for offset, info, addend in struct.iter_unpack("<QQq", rela.data()):
    if offset in slots:
        if info == 8:
            found[offset] = addend
        else:
            if not (info & 0xffffffff == 6):
                raise AssertionError()
            found[offset] = symbols.get_symbol(info >> 32).name
if not (found == slots):
    raise AssertionError()
for va, expected in [
    (0x5c8f750, 0x64e0938), (0x5c8f766, 0x64e09b0),
    (0x5c8ff30, 0x64e0938), (0x5c8ff4a, 0x64e09b0),
    (0x5c8faa2, 0x64ec690), (0x5c90129, 0x64ec690),
]:
    i = ins[va]
    if not (i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP):
        raise AssertionError()
    slot = va + i.size + i.disp
    if not (slot == expected):
        raise AssertionError()
    dest = found[slot]
    print(f"{va:x} call [{slot:x}] ->", hex(dest) if isinstance(dest, int) else dest)

for va, target in [
    (0x5cab5f4, 0x5c8e790), (0x5c8e9a6, 0x5c8e790),
    (0x5c8fb14, 0x5ca1930), (0x5c9018d, 0x5ca1930),
]:
    i = ins[va]
    if not (i.mnemonic == "call" and i.operands[0].imm == target):
        raise AssertionError()

for va, mnemonic, target in [
    (0x5c8e82a, "je", 0x5c8e868), (0x5c8e830, "je", 0x5c8e861),
    (0x5cab633, "je", 0x5cab5d0), (0x5c8e9d3, "ja", 0x5c8e9a0),
    (0x5c8fb6a, "jne", 0x5c8f710), (0x5c901af, "jne", 0x5c90243),
]:
    if not (ins[va].mnemonic == mnemonic and ins[va].operands[0].imm == target):
        raise AssertionError()

table = 0x948920
leaf = table + struct.unpack("<i", read(table + 4, 4))[0]
if not (ins[leaf].mnemonic == "xor" and ins[leaf].op_str in ("eax, eax", "al, al")):
    raise AssertionError()
if not (ins[leaf + ins[leaf].size].mnemonic == "ret"):
    raise AssertionError()
print("errno 2 leaf", hex(leaf))
for lo, hi in [
    (0x5c8e7ff, 0x5c8e807), (0x5c8e825, 0x5c8e830), (0x5c8e861, 0x5c8e86e),
    (0x5cab5f4, 0x5cab5f4), (0x5cab61d, 0x5cab633), (0x5c8e9a6, 0x5c8e9d3),
    (0x5c8f73d, 0x5c8f76c), (0x5c8f792, 0x5c8f7a1), (0x5c8f96e, 0x5c8f975),
    (0x5c8fb14, 0x5c8fb19), (0x5c8fb34, 0x5c8fb6a), (0x5c8feae, 0x5c8fec9),
    (0x5c8ffe0, 0x5c8ffee), (0x5ca1930, 0x5ca1945), (leaf, leaf),
    (0x5c9018d, 0x5c90192), (0x5c901ad, 0x5c901af),
]:
    for va, i in ins.items():
        if lo <= va <= hi:
            print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def dot_edge(data):
    cmp, branch = md.disasm(data, 0x5c8e861)
    return (cmp.mnemonic == "cmp" and cmp.op_str == "byte ptr [rsi], 0x2e"
            and branch.mnemonic == "je" and branch.operands[0].imm == 0x5c8e868)


edge = bytearray(read(0x5c8e861, 5))
if not (dot_edge(edge)):
    raise AssertionError()
edge[2] ^= 1
if not (not dot_edge(edge)):
    raise AssertionError()
print("rejected dot -> slash mutation", edge.hex())

print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    env = dict(os.environ, TMPDIR=str(Path(tmp).resolve()))
    old = subprocess.check_output(["git", "show", f"{BASE}:{SRC}"], text=True)
    marker = "#[cfg(test)]"
    case = Path(tmp) / "base.rs"
    case.write_text(old.split(marker)[0] + marker + SRC.read_text().split(marker)[1])
    exe = Path(tmp) / "base"
    subprocess.run(["rustc", "+1.95.0", "--edition", "2021", "--test", case,
                    "-o", exe], check=True, env=env)
    run = subprocess.run([exe, "trailing_dot"], capture_output=True, text=True, env=env)
    if not (run.returncode == 101 and "on an `Ok` value" in run.stdout):
        raise AssertionError()
    print("base", next(line for line in run.stdout.splitlines() if "unwrap_err" in line))
    run = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
                          "--manifest-path", SRC.with_name("Cargo.toml"), "--target-dir", tmp,
                          "--", "--test-threads=1"], env=env, check=True, text=True,
                         stdout=subprocess.PIPE)
    if not ("trailing_dot_does_not_add_a_missing_directory_to_replay ... ok" in run.stdout):
        raise AssertionError()
    print(run.stdout.strip())
