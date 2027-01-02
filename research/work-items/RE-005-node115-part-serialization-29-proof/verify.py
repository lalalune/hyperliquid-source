"""Static #115 prefix and callback checks plus offline crate tests. Run from repo root."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
blob = Path("artifacts/node/115/hl-node").read_bytes()
if hashlib.sha256(blob).hexdigest() != SHA or not __debug__:
    sys.exit("wrong node or disabled assertions")
print("RE-005 #3907 node #115", SHA, "capstone", cs.__version__)
sec = {s["name"]: s for s in sections(blob)}


def read(section, va, size):
    s = sec[section]
    delta = va - s["address"]
    assert 0 <= delta <= s["size"] - size
    off = s["offset"] + delta
    return blob[off:off + size]


ranges = {
    0x2cdc130: 0x2cdc7d1, 0x232c3c0: 0x232c5eb, 0x2e4c0d0: 0x2e4c143,
    0x2cd7ca0: 0x2cd7d13, 0x2cd7ac0: 0x2cd7ba5, 0x58225c0: 0x58226fc,
    0x5822700: 0x582270e, 0x26e2c30: 0x26e2e73,
}
fdes = {f["start"]: f["end"] for f in fde_extents(blob)[1] if f["section"] == ".text"}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for start, end in ranges.items():
    assert fdes[start] == end
    print(f"FDE {start:#x}..{end:#x}")
    if start == 0x26e2c30:
        continue  # next field
    body = {i.address: i for i in md.disasm(read(".text", start, end-start), start)}
    last = list(body.values())[-1]
    assert last.address + last.size == end
    for i in body.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in body, hex(i.address)
    code.update(body)


def check(va, mnemonic, operands=None):
    i = code[va]
    assert i.mnemonic == mnemonic and (operands is None or i.op_str == operands), (hex(va), i.op_str)
    print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    return i


def rip(i):
    return i.address + i.size + i.disp


def callback(i):
    if not i.operands:
        raise ValueError("callback instruction has no operands")
    assert i.reg_name(i.operands[0].reg) == "rdx"
    if rip(i) != 0x2e4c0d0:
        raise ValueError("wrong element callback")


check(0x2cdc141, "mov", "r12, rsi")
check(0x2cdc153, "cmp", "rdx, -0x15")
check(0x2cdc157, "ja", "0x2cdc77f")
check(0x2cdc77f, "jmp", "0x2cdc185")
check(0x2cdc162, "add", "rdx, 0x14")
check(0x2cdc166, "mov", "qword ptr [r12 + 0x20], rdx")
check(0x2cdc16e, "ja", "0x2cdc185")
check(0x2cdc175, "cmp", "rax, 0x13")
check(0x2cdc179, "ja", "0x2cdc191")
check(0x2cdc17b, "mov", "ecx, 0x14")
check(0x2cdc180, "sub", "rcx, rax")
check(0x2cdc196, "lea", "rdx, [rcx + 0x14]")
check(0x2cdc19a, "add", "rax, -0x14")
for va in (0x2cdc19e, 0x2cdc1a3, 0x2cdc1a8, 0x2cdc1aa, 0x2cdc1b5, 0x2cdc1c1):
    check(va, "mov")
check(0x2cdc1b9, "movzx")
load = check(0x2cdc1c7, "lea")
callback(load)
bad = bytearray(load.bytes)
bad[load.disp_offset] ^= 1
try:
    callback(next(md.disasm(bytes(bad), load.address)))
except ValueError as e:
    print("rejected mutated LEA", bad.hex(), e)
else:
    sys.exit("accepted corrupt callback")
check(0x2cdc1ce, "lea", "rdi, [rsp + 0x28]")
check(0x2cdc1d3, "mov", "rsi, r12")
check(0x2cdc1d6, "call", "0x232c3c0")
check(0x2cdc1e0, "cmp", "al, 0x12")
check(0x2cdc1e2, "jne", "0x2cdc2b5")
check(0x2cdc2d5, "mov", "byte ptr [rbx + 8], al")
check(0x2cdc1ff, "call", "0x26e2c30")
check(0x232c3ce, "mov", "r14, rdx")
check(0x232c3dc, "call", "0x2cd7ac0")
check(0x232c401, "shl", "rax, 5")
check(0x232c40f, "mov", "qword ptr [r15 + 0x20], rax")
check(0x232c416, "jbe", "0x232c447")
check(0x232c4e0, "add", "rax, -0x20")
check(0x232c4f0, "call", "r14")
check(0x2e4c0dd, "call", "0x2cd7ca0")
check(0x2e4c0e7, "jne", "0x2e4c10b")
check(0x2cd7cb6, "add", "rcx, 0x20")
check(0x2cd7cd0, "cmp", "rcx, 0x1f")
check(0x2cd7cd4, "ja", "0x2cd7ceb")
check(0x2cd7cdb, "sub", "rdx, rcx")
check(0x2cd7cef, "lea", "rdi, [rdx + 0x20]")
check(0x2cd7ad4, "add", "rax, 8")
check(0x2cd7aed, "cmp", "rax, 8")
check(0x2cd7af1, "jbe", "0x2cd7b61")
rela = sec[".rela.dyn"]
slots = {off: val for off, kind, val in struct.iter_unpack(
    "<QQq", read(".rela.dyn", rela["address"], rela["size"])) if kind == 8}
for va, dest in [(0x2cd7b6a, 0x58225c0), (0x2cd7b82, 0x5822700), (0x58226d9, 0x5822700)]:
    slot = rip(check(va, "call"))
    assert slots[slot] == dest
    print(f"RELATIVE {slot:#x} -> {dest:#x}")
check(0x58225cd, "lea", "r9, [rcx + 1]")
check(0x58225dc, "mov", "qword ptr [rsi + 8], r10")
check(0x58225f8, "mov", "qword ptr [rdi + 8], 1")
for lea, arm, expected in [(0x2cd7b16, 0x2cd7b75, 2), (0x5822616, 0x58226cc, 3)]:
    base = rip(check(lea, "lea"))
    rel, = struct.unpack("<i", read(".rodata", base + 3*4, 4))
    assert base + rel == arm
    print(f"0xfe table {base:#x}[3] -> {arm:#x}")
    check(arm+3, "mov", f"esi, {expected}")
    check(arm+8, "mov", "edx, 4")
check(0x5822703, "mov", "byte ptr [rdi], 3")
check(0x5822706, "mov", "byte ptr [rdi + 1], sil")
check(0x582270a, "mov", "byte ptr [rdi + 2], dl")
for command in ("rustc +1.95.0 --version", "cargo +1.95.0 test --release --locked --offline -j2 "
                "--manifest-path src/node115-bincode-container-codec/Cargo.toml -- --test-threads=1"):
    print(command, flush=True)
    subprocess.run(command.split(), check=True)
print("PASS RE-005 prefix, callback mutation and crate tests")
