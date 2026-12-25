#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run from repository root. Only the local Rust test executable runs."""
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("Linux AMD64 #115", digest)
elf = ELFFile(target.open("rb"))
sections = [s for s in elf.iter_sections() if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS"]


def read(va, size):
    for s in sections:
        off = va - s["sh_addr"]
        if 0 <= off <= s["sh_size"] - size:
            elf.stream.seek(s["sh_offset"] + off)
            data = elf.stream.read(size)
            assert len(data) == size
            return data
    raise ValueError(hex(va))


hdr = elf.get_section_by_name(".eh_frame_hdr")
base = hdr["sh_addr"]
h = hdr.data()
assert h[:4] == bytes.fromhex("011b033b")
count, = struct.unpack_from("<I", h, 8)
table = {base + a: base + f for a, f in struct.iter_unpack("<ii", h[12:12 + count * 8])}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
caller = 0x3bfdb40
for start in (caller, 0x4131db0, 0x41bdb00, 0x41ce910, 0x4152580,
              0x2eabb50, 0x41c6610, 0x3d50540):
    fde = table[start]
    length, cie, rel, size = struct.unpack("<IIiI", read(fde, 16))
    assert length >= 12 and cie and fde + 8 + rel == start
    body = read(start, size)
    ins = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == size
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
    code.update(ins)
    print(f"FDE {fde:#x} {start:#x}+{size} insns={len(ins)}")


def check(at, mnemonic, operands=None):
    i = code[at]
    assert i.mnemonic == mnemonic and (operands is None or i.op_str == operands), (hex(at), i.op_str)
    print(f"{at:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    return i


def rip(i):
    mem = i.operands[-1].mem
    assert mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + mem.disp


for at, dst in [(0x3bfdca0, 0x4131db0), (0x3bfddc4, 0x4130820), (0x3bfde37, 0x4152580),
                (0x4131e46, 0x3d50540), (0x4131f0b, 0x41bdb00), (0x4131f83, 0x37c4430),
                (0x4131fa5, 0x41bdb00), (0x41bdb77, 0x41ce910), (0x41bdb8d, 0x41d06f0),
                (0x415261a, 0x3d50540), (0x41526c3, 0x37c5980)]:
    check(at, "call", hex(dst))
check(0x41bdb3b, "mov", "byte ptr [rax + rsi], 0x92")
check(0x4131f75, "lea", "rdx, [rax + 0x18]")
slot = rip(check(0x41526aa, "mov"))
assert slot == rip(check(0x41cea08, "call")) == 0x64e4d08
rela = elf.get_section_by_name(".rela.dyn").data()
assert [(info, add) for off, info, add in struct.iter_unpack("<QQq", rela)
        if off == slot] == [(8, 0x2eabb50)]
print("R_X86_64_RELATIVE 0x64e4d08 -> 0x2eabb50")
for setup, call, write in [(0x41ce9fb, 0x41cea08, 0x41cea14),
                           (0x41526ef, 0x4152702, 0x415270a),
                           (0x4152732, 0x4152745, 0x415274d)]:
    check(setup, "mov", "esi, 0x2a")
    check(setup + 5, "mov", "ecx, 0x14")
    check(call - 3, "xor", "r8d, r8d")
    if call != 0x41cea08:
        check(call, "call", "rbx")
    check(write, "call", "0x41c6610")
check(0x2eabb62, "mov", "word ptr [rdi], 0x7830")
check(0x2eabb77, "shr", "r10d, 4")
check(0x2eabb84, "test", "r8b, r11b")
check(0x2eabba6, "and", "r9d, 0xf")
digits = rip(check(0x2eabb89, "lea"))
assert digits == rip(check(0x2eabbaa, "lea"))
check(0x41c6627, "cmp", "ebx, 0x20")
check(0x41c662a, "jae", "0x41c6688")
check(0x41c6688, "cmp", "r13d, 0x100")
check(0x41c66a9, "mov", "byte ptr [rdi + r12], 0xd9")
check(0x41c66be, "mov", "byte ptr [rdi + r12], bl")
check(0x3d5055b, "cmp", "edx, 0x10")
check(0x3d50561, "mov", "ebp, 0x90")
check(0x3d50566, "cmovae", "ebp, eax")

build = Path("work/new565/final")
env = dict(os.environ, RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings")
args = ["-j2", "-q", "--release", "--locked", "--offline", "--manifest-path",
        "src/node115-assets-token-genesis-ser/Cargo.toml", "--target-dir", str(build)]
cargo = ["cargo", "+1.95.0"]
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
subprocess.run(cargo + ["build", "--bin", "recon"] + args, env=env, check=True)
tests = subprocess.check_output(cargo + ["test", "-p", "token_genesis_ser", "--test",
    "genesis_wire"] + args + ["--", "--nocapture", "--test-threads=1"], env=env, text=True)
assert "2 passed" in tests
outputs = [bytes.fromhex(x) for x in re.findall(r"wire=([a-f0-9]+)", tests)]
assert len(outputs) == 2
print("2 Rust tests passed including empty, 15/16 and legacy array control")


def compare_wire(alphabet, observed):
    def text(raw):
        return b"\xd9\x2a0x" + bytes(alphabet[n] for b in raw for n in (b >> 4, b & 15))

    low = text(bytes(20))
    high = text(bytes([255]) * 20)
    mid = text(bytes.fromhex("0abcdef0") + bytes(range(1, 17)))
    rows = [high + b"\xcf" + b"\xff" * 8, mid + b"\xcc\x80", low + b"\x7f"]
    for order, wire in zip((rows, rows[::-1]), observed, strict=True):
        expected = b"\x93\x93" + b"".join(b"\x92" + r for r in order)
        expected += b"\x91\x92\x01\x02\x92" + low + high
        if expected != wire:
            raise ValueError("wire mismatch")


alphabet = read(digits, 16)
print(hex(digits), alphabet)
compare_wire(alphabet, outputs)
for route, data in zip(("ring", "tree"), outputs):
    print(route, len(data), data.hex())
for name, chars, data in [("corrupt ELF digit f", alphabet[:-1] + b"F", outputs),
                          ("truncated blacklist", alphabet, [outputs[0], outputs[1][:-1]])]:
    try:
        compare_wire(chars, data)
    except ValueError as exc:
        assert str(exc) == "wire mismatch"
        print("rejected", name)
    else:
        raise AssertionError(name)


def object_body(pattern, match):
    found = []
    for path in sorted((build / "release/deps").glob(pattern)):
        with path.open("rb") as f:
            if f.read(4) != b"\x7fELF":
                continue
            obj = ELFFile(f)
            for sec in obj.iter_sections():
                if not sec.name.startswith(".text.") or not match(sec):
                    continue
                reloc = obj.get_section_by_name(".rela" + sec.name)
                symbols = obj.get_section(reloc["sh_link"])
                fields = []
                for row in reloc.iter_relocations():
                    sym = symbols.get_symbol(row["r_info_sym"])
                    data = b""
                    name = sym.name
                    if isinstance(sym["st_shndx"], int):
                        source = obj.get_section(sym["st_shndx"])
                        name = name or source.name
                        off = sym["st_value"]
                        data = source.data()[off:off + sym["st_size"]]
                    fields.append((row["r_offset"], row["r_info_type"], row["r_addend"],
                                   name, data))
                found.append((sec.data(), sorted(fields)))
    assert len(found) == 1, len(found)
    return found[0]


original, fields = object_body("recon-*token_genesis_ser*.rcgu.o",
    lambda s: "12TokenGenesis" in s.name and s.data_size == 1083)
print("pinned TokenGenesis owned Vec serializer", original.hex())
native = read(caller, len(original))
roles = ["4User", "existing_token_balances", "5Token", "8BTreeSet"] + ["do_reserve_and_handle"] * 7
mask = set()
for (off, kind, addend, sym, data), role in zip(fields, roles, strict=True):
    assert addend == -4
    dest = caller + off - addend + struct.unpack_from("<i", native, off)[0]
    if role == "existing_token_balances":
        assert kind == 2 and data == role.encode() == read(dest, len(data))
    else:
        assert kind == 4 and role in sym and code[caller + off - 1].op_str == hex(dest)
        if role == "do_reserve_and_handle":
            assert dest == 0x43bd910
        else:
            assert "collect_seq" in sym
    print(f"+{off:#x} R_X86_64_{'PC32' if kind == 2 else 'PLT32'} -4 {role} -> {dest:#x}")
    mask.update(range(off, off + 4))
diff = {i for i, pair in enumerate(zip(original, native)) if pair[0] != pair[1]}
assert len(diff) == 34 and len(mask) == 44 and not diff - mask
print("caller 1049/1083 raw equal, 34 differences inside 44 relocation bytes, 0 outside")
wire, fields = object_body("genesis_wire-*genesis_wire.*rcgu.o",
    lambda s: "8UserTextNtNt" in s.name and "3ser9Serialize9serialize" in s.name
    and "10SerializerINt" in s.name and "5alloc3vec3Vech" in s.name)
print("new UserText owned Vec serializer (semantic only)", len(wire), wire.hex())
for off, kind, addend, sym, data in fields:
    name = re.sub(r"Cs\w+?_", "Cs_", sym.split(".llvm.")[0])
    if name.startswith("anon."):
        name = "anon " + hashlib.sha256(data).hexdigest()[:16]
    print(f"+{off:#x} ELF type={kind} addend={addend} {name}")

assert any(data == alphabet and kind == 2 for _, kind, _, _, data in fields)
assert any("9write_str" in name and kind == 4 for _, kind, _, name, _ in fields)
print("UserText has target digit alphabet and rmp write_str relocation")
