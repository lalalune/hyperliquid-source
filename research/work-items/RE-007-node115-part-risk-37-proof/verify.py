"""Offline RE-007 #3916 comparison. Run from the repository root."""
import hashlib
import os
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError("wrong node")
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
stream = target.open("rb")
elf = ELFFile(stream)


def read(section, va, size):
    sec = elf.get_section_by_name(section)
    off = va - sec["sh_addr"]
    assert 0 <= off and off + size <= sec["sh_size"]
    stream.seek(sec["sh_offset"] + off)
    return stream.read(size)


def body(start, size, frame):
    # FDE record after its length and CIE pointer, signed pcrel sdata4.
    delta, span = struct.unpack("<iI", read(".eh_frame", frame + 8, 8))
    assert frame + 8 + delta == start and span == size
    ins = {i.address: i for i in md.disasm(read(".text", start, size), start)}
    assert sum(i.size for i in ins.values()) == size
    print(f"FDE {frame:x} {start:x}..{start+size:x} {len(ins)} instructions")
    return ins


def rip(i):
    op = i.operands[-1]
    assert op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


def expect(code, pc, *rows):
    for row in rows:
        i = code[pc]
        assert f"{i.mnemonic} {i.op_str}" == row, (hex(pc), row, i.op_str)
        pc += i.size
    return pc


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


rela = elf.get_section_by_name(".rela.dyn")
def checked_slots(raw):
    slots = {a: (info, value) for a, info, value in struct.iter_unpack("<QQq", raw)}
    if slots.get(0x64e7dd8) != (8, 0x448e650):
        raise ValueError("wrong outcome helper")
    return slots


raw = rela.data()
slots = checked_slots(raw)
bad = bytearray(raw)
bad[raw.index(struct.pack("<QQq", 0x64e7dd8, 8, 0x448e650)) + 16] ^= 1
try:
    checked_slots(bad)
except ValueError:
    print("PASS rejected one-byte RELA addend corruption before disassembly")
else:
    raise ValueError("accepted misdirected caller")
for slot, dest in [(0x64e7dd0, 0x3c0c7c0), (0x64e7dd8, 0x448e650), (0x64df4a0, 0x635de30)]:
    assert slots[slot] == (8, dest)
    print(f"RELATIVE {slot:x} -> {dest:x}")
info, add = slots[0x64df9f8]
assert info & 0xffffffff == 6 and add == 0
assert elf.get_section(rela["sh_link"]).get_symbol(info >> 32).name == "bcmp"
print("GLOB_DAT 64df9f8 bcmp")
body(0x3c0c7c0, 236, 0xe50c70)
for base, frame in [(0x2c59960, 0x118d190), (0x55cfe90, 0x135db80), (0x55d1ff0, 0x135dbd4)]:
    c = body(base, 8544, frame)
    for offset, slot in [(0x16f9, 0x64e7dd0), (0x177a, 0x64e7dd8)]:
        call = c[base + offset]
        assert call.mnemonic == "call" and rip(call) == slot
        show(call)
    expect(c, base + 0x16f4, "lea rdi, [rsp + 0x10]")
    expect(c, base + 0x16ff, "movzx eax, word ptr [rsp + 0x10]", "cmp eax, 0x1a2",
           f"jne {base + 0x1bba:#x}", "lea rsi, [r14 + 0x1f8]",
           "mov rax, qword ptr [rsp + 0x28]", "mov qword ptr [rsp + 0xd6], rax",
           "movups xmm0, xmmword ptr [rsp + 0x18]", "movups xmmword ptr [rsp + 0xc6], xmm0",
           "movaps xmmword ptr [rsp + 0x2d0], xmm0", "mov qword ptr [rsp + 0x2e0], rax")
    expect(c, base + 0x176d, "lea rcx, [rsp + 0x2d0]", "lea r8, [rsp + 0x10]")
    expect(c, base + 0x1780, "movzx eax, word ptr [rsp + 0x170]", "cmp eax, 0x1a2",
           f"jne {base + 0x1c42:#x}")
    for off in (0x1709, 0x1730, 0x1738, 0x176d):
        show(c[base + off])

h = body(0x448e650, 576, 0xebd4a8)
for i in h.values():
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].imm in h
    if i.group(cs.CS_GRP_CALL) or i.group(cs.CS_GRP_JUMP) or i.mnemonic == "cmp":
        show(i)
expect(h, 0x448e661, "mov r12, rcx", "mov r14, rdx", "mov r13, rsi", "mov rbx, rdi")
expect(h, 0x448e68f, "call 0x35bee20", "cmp dword ptr [rsp], 1", "je 0x448e760")
expect(h, 0x448e6b4, "call 0x455c510", "test al, 1", "jne 0x448e760",
       "cmp rdx, qword ptr [r13 + 0x18]", "jae 0x448e760")
expect(h, 0x448e6ee, "movabs rbp, 0x8000000000000000")
expect(h, 0x448e716, "call 0x44e0810", "inc rbp", "cmp qword ptr [r13 + 0x50], rbp",
       "jne 0x448e746", "mov rdx, qword ptr [r13 + 0x68]",
       "cmp rdx, qword ptr [r12 + 0x10]", "jne 0x448e746",
       "mov rsi, qword ptr [r12 + 8]", "mov rdi, qword ptr [r13 + 0x60]")
assert rip(h[0x448e738]) == 0x64df9f8
expect(h, 0x448e73e, "test eax, eax", "je 0x448e7ca", "mov word ptr [rbx], 0x191")
expect(h, 0x448e7ca, "lea r12, [r14 + 0x18]", "mov rdi, rsp", "mov rsi, r13",
       "mov rdx, r12", "mov rcx, r15")
expect(h, 0x448e7da, "call 0x4491d50", "cmp word ptr [rsp], 0x1a2", "jne 0x448e831",
       "mov rsi, qword ptr [r13 + 8]", "mov rdx, qword ptr [r13 + 0x10]",
       "mov rdi, rsp", "mov rcx, r12", "call 0x4491460", "mov rsi, qword ptr [rsp]",
       "mov r15, qword ptr [rsp + 0x10]", "test rsi, rsi", "je 0x448e815")
assert rip(h[0x448e80f]) == 0x64df4a0
expect(h, 0x448e815, "cmp r15, 0x1a", "jae 0x448e873", "lea rdi, [rbx + 8]",
       "mov rsi, r14", "mov rdx, r12", "call 0x44917e0", "mov word ptr [rbx], 0x1a2")
expect(h, 0x448e86b, "movaps xmmword ptr [rbx], xmm0", "jmp 0x448e7b8",
       "mov word ptr [rbx], 0x191")
expect(h, 0x448e7a8, "mov word ptr [rbx], 0x191")
expand = body(0x4491460, 885, 0x12a59cc)
expect(expand, 0x4491705, "add r12, rbx", "mov qword ptr [rsp + 0x18], r12",
       "mov rax, qword ptr [rsp + 0x68]", "mov qword ptr [rax + 0x10], r12")


def literal(data, expected):
    if data != expected:
        raise ValueError("static message mismatch")


for addr, length_pc, msg in [
    (0x448e7ad, 0x448e760, b"invalid template id"),
    (0x448e74b, 0x448e756, b"named outcome template does not have the question template as parent"),
    (0x448e878, 0x448e883, b"name too long"),
]:
    va = rip(h[addr])
    data = read(".rodata", va, h[length_pc].operands[-1].imm)
    literal(data, msg)
    print(hex(va), len(data), data)
try:
    literal(data[:-1] + b"!", msg)
except ValueError:
    print("PASS rejected corrupt final byte of actual length error")
else:
    raise ValueError("accepted corrupt literal")
stream.close()

# Test the real crate and inspect the optimized test instantiation, including
# the ELF relocation records before the linker fills in call destinations.
out = Path("work/risk37").resolve()
os.environ.update(CARGO_BUILD_JOBS="2", CARGO_TARGET_DIR=str(out))
flags = ["--offline", "--locked", "--manifest-path", "src/node115-risk-question-template/Cargo.toml"]
version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
assert version.startswith("rustc 1.95.0 ")
print(version)
for action, extra in [
    ("test", []),
    ("rustc", ["--profile", "test", "--bin", "risk_question_template", "--",
               "-C", "opt-level=3", "-C", "codegen-units=1", "--emit=obj"]),
]:
    cmd = ["cargo", "+1.95.0", action, *flags, *extra]
    print(" ".join(cmd))
    run = subprocess.run(cmd, capture_output=True, text=True)
    if run.returncode:
        raise RuntimeError(run.stderr[-1600:])
    if action == "test":
        assert "test named_tests::parent_and_expanded_length ... ok" in run.stdout
    for line in sorted(run.stdout.splitlines()):
        if line.startswith("test ") and line.endswith(" ... ok"):
            print(line)

obj, = (out / "debug/deps").glob("risk_question_template-*.o")
with obj.open("rb") as f:
    built = ELFFile(f)
    section, = (s for s in built.iter_sections() if s.name.startswith(".text.") and
                "19check_named_outcome" in s.name)
    code = section.data()
    rows = {i.address: i for i in md.disasm(code, 0)}
    rel = built.get_section_by_name(".rela" + section.name)
    symtab = built.get_section(rel["sh_link"])
    calls = {}
    for r in rel.iter_relocations():
        sym = symtab.get_symbol(r["r_info_sym"])
        name = sym.name or built.get_section(sym["st_shndx"]).name
        for key in ("13template_name", "bcmp", "7outcome6expand"):
            if key in name:
                kind = r["r_info_type"]
                assert kind == (9 if key == "bcmp" else 4) and r["r_addend"] == -4
                offset = r["r_offset"]
                calls[key] = offset - (2 if kind == 9 else 1)
                print(f"RELA +{offset:x} type={kind} {name} -4")
    prefix, compare, render = (calls[k] for k in ("13template_name", "bcmp", "7outcome6expand"))
    assert prefix < compare < render
    for start, count in [(prefix, 4), (compare, 3), (render, 4)]:
        assert rows[start].mnemonic == "call"
        pc = start
        for _ in range(count):
            show(rows[pc])
            pc += rows[pc].size
    assert rows[prefix + 10].op_str == "eax, 0x1a2" and rows[prefix + 15].mnemonic == "jne"
    assert rows[compare + 6].mnemonic == "test" and rows[compare + 8].mnemonic == "je"
    limit = rows[render + 10]
    assert limit.mnemonic == "cmp" and rows[limit.address + limit.size].mnemonic == "jbe"
    bound = limit.operands[-1].imm
    reject_at = h[0x448e815].operands[-1].imm
    assert bound + 1 == reject_at
    for n in (0, 24, 25, 26, 27, (1 << 63) - 1):
        assert (n <= bound) == (n < reject_at)
        print(f"expanded bytes {n} pass={n <= bound}")
