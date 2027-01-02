"""RE-001 #3906. Check selected static links from ignore rules to short retry."""
import hashlib
from pathlib import Path
import subprocess

import capstone as cs

elf = Path("artifacts/node/115/hl-node")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise SystemExit("requires assertions")
image = elf.read_bytes()
if not (hashlib.sha256(image).hexdigest() == sha):
    raise AssertionError()
print("RE-001 #3906 Linux x86-64 #115", sha, "Capstone", cs.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
code = {}
for start, end in [(0x1507f10, 0x1508af7), (0x1509b70, 0x150acf5),
                   (0x150c020, 0x150c1de), (0x154a360, 0x154a89d),
                   (0x154ce40, 0x154cfe0), (0x1688780, 0x1688797),
                   (0x1680500, 0x16806c0)]:
    body = image[start - 4096:end - 4096]
    ins = list(decoder.disasm(body, start))
    if not (sum(i.size for i in ins) == len(body)):
        raise AssertionError()
    code.update((i.address, i) for i in ins)
    print(f"{start:x}..{end:x}", len(ins), "instructions")

slots = {0x63fbf80: 0x46587f, 0x64df6e8: 0x141e3a0, 0x64e0b10: 0x1688780,
         0x64df6f0: 0x1680500, 0x64e0af8: 0x1507f10, 0x64e0008: 0x154ce40,
         0x64df9f8: "bcmp@GLIBC_2.2.5"}
for line in subprocess.check_output(["readelf", "-rW", elf], text=True).splitlines():
    fields = line.split()
    if not fields or len(fields[0]) != 16:
        continue
    slot = int(fields[0], 16)
    if slot in slots:
        expected = slots.pop(slot)
        if isinstance(expected, int):
            if not (fields[2] == "R_X86_64_RELATIVE" and int(fields[3], 16) == expected):
                raise AssertionError()
        else:
            if not (fields[2] == "R_X86_64_GLOB_DAT" and fields[4] == expected):
                raise AssertionError()
        print(line.rstrip())
if not (not slots):
    raise AssertionError()
if not (int.from_bytes(image[0x63f9f88:0x63f9f90], "little") == 15):
    raise AssertionError()
for va, value in [(0x46587f, b"crit_msg_ignore"), (0x4399ba, b"\xc0\x06label=\xc0\x02: \xc0\0"),
                  (0x431560, b"\xc0\xc0\x01 \xc0\0")]:
    if not (image[va:va + len(value)] == value):
        raise AssertionError()
    print(hex(va), repr(value))


def check(c):
    def rip(va):
        i = c[va]
        mem = i.operands[-1].mem
        if not (mem.base == cs.x86.X86_REG_RIP):
            raise AssertionError()
        return va + i.size + mem.disp

    def disp(va, operand):
        return c[va].operands[operand].mem.disp

    if not (rip(0x154a3b7) == 0x63fbf80 and c[0x150c035].op_str == "0x154a360"):
        raise AssertionError()
    # First tracker starts at +0x30. Link its reader output and fallback to the call.
    for read, empty, load in [(0x154a6c4, 0x154a682, 0x1509f5e),
                              (0x154a6cd, 0x154a68a, 0x1509f63)]:
        if not (disp(read, 0) == disp(empty, 0) == disp(load, 1) - 0x30):
            raise AssertionError()
    if not (disp(0x150c079, 1) == disp(0x154a6c4, 0)):
        raise AssertionError()
    if not (c[0x150c079].operands[0].reg == c[0x150c08b].operands[1].reg):
        raise AssertionError()
    if not (disp(0x150c08b, 0) == disp(0x1509f5e, 1) == 0x50):
        raise AssertionError()
    if not (rip(0x1509e17) == 0x4399ba and rip(0x1509e7d) == 0x431560):
        raise AssertionError()
    if not (rip(0x1509e1e) == 0x64df6e8 and rip(0x1509e0b) == 0x64e0b10):
        raise AssertionError()
    if not (rip(0x1688791) == 0x64df6f0):
        raise AssertionError()
    if not (c[0x1509e44].operands[1].imm == 1 and c[0x168068b].op_str == "rbx, 1"):
        raise AssertionError()
    second = disp(0x1509e84, 1)
    if not (disp(0x1509e9b, 1) == second + 8 and disp(0x1509ea8, 1) == second + 16):
        raise AssertionError()
    if not (disp(0x1509ea0, 0) == disp(0x1509f6b, 1) and c[0x1509f73].op_str == "r8, rbx"):
        raise AssertionError()
    if not (rip(0x1509f76) == 0x64e0af8 and c[0x1509f68].op_str == "rdx, r15"):
        raise AssertionError()
    if not (rip(0x15080a2) == rip(0x15081fc) == 0x64df9f8):
        raise AssertionError()
    if not ([v for v, i in c.items() if i.mnemonic == "call" and i.op_str == "0x150cd90"] == [
        0x15086b9, 0x1508742, 0x15087a8, 0x15087f0, 0x1508893, 0x1508906]):
        raise AssertionError()
    # Only the successful short gate reaches the matching logic.
    for read in (0x150a079, 0x150a17a, 0x150a394):
        if not (disp(read, 1) == disp(0x1509f7c, 0) == 14):
            raise AssertionError()
    if not (disp(0x1509d8d, 1) + disp(0x154ce54, 1) == disp(0x150a3e2, 0) == -24):
        raise AssertionError()
    if not (rip(0x1509d94) == 0x64e0008):
        raise AssertionError()
    for va, expected in [
        (0x1507f2a, "mov r9, r8"), (0x1507f2d, "mov r10, rcx"),
        (0x150803c, "mov r13, qword ptr [r8 + 0x10]"), (0x1508040, "mov bpl, 1"),
        (0x1508048, "mov r12, qword ptr [r8 + 8]"), (0x150804c, "cmp r13, r9"),
        (0x1508020, "add r8, 0x18"), (0x1508024, "test bpl, 1"),
        (0x1508028, "je 0x1507fa0"), (0x1508036, "je 0x1508a5b"),
        (0x1508046, "je 0x1508020"), (0x150804f, "jae 0x1508090"),
        (0x1508074, "je 0x1508020"), (0x1508090, "jne 0x1507fa0"),
        (0x15080b7, "sete bpl"), (0x1508204, "je 0x1508525"),
        (0x1508220, "jbe 0x15081f0"), (0x1508222, "jmp 0x1507fa0"),
        (0x1508a5b, "mov al, 1"), (0x1509da0, "je 0x150a083"),
        (0x150a1b8, "or bpl, dl"), (0x150a1c0, "jne 0x150a399"),
        (0x150a399, "test dl, dl"), (0x150a39b, "je 0x150a3f2"),
        (0x150a3e2, "mov dword ptr [rsi - 0x18], 0"),
        (0x154cfbe, "add rbx, 8"), (0x154cfcc, "mov qword ptr [rbx], rax"),
        (0x150a0ab, "jmp 0x150a934"), (0x154cfb8, "jmp 0x154cfd1"),
        (0x154ce59, "je 0x154cfbe"), (0x154cfcf, "mov al, 1")]:
        if not ((c[va].mnemonic + " " + c[va].op_str) == expected):
            raise AssertionError(hex(va))


check(code)
for va in (0x154a3b7, 0x154a535, 0x154a53f, 0x154a561, 0x154a56b, 0x154a570,
           0x154a58d, 0x154a592, 0x154a5a1, 0x154a5a6, 0x154a6bf, 0x154a6c4, 0x154a6c8, 0x154a6cd, 0x154a682, 0x154a68a,
           0x150c035, 0x150c079, 0x150c08b, 0x1509e17, 0x1509e35, 0x1509e44,
           0x1688787, 0x168878a, 0x1688791, 0x168051a, 0x168051d, 0x168068b,
           0x1509e7d, 0x1509e84, 0x1509e8e,
           0x1509e9b, 0x1509ea0, 0x1509ea8, 0x1509f5e, 0x1509f63, 0x1509f68,
           0x1509f6b, 0x1509f73, 0x1509f76, 0x1509f7c, 0x150a1b8, 0x150a1c0,
           0x150a399, 0x150a39b, 0x1507f2a, 0x1507f2d, 0x1507fe9, 0x1507fed, 0x1508020,
           0x1508024, 0x1508028, 0x150802e, 0x1508036, 0x150803c, 0x1508040,
           0x1508046, 0x1508048, 0x150804c, 0x150804f, 0x1508070, 0x1508074,
           0x1508090, 0x15080a2, 0x15080b7, 0x15081fc, 0x1508204, 0x150820a,
           0x150820d, 0x1508210, 0x1508220, 0x1508222, 0x150823d, 0x15083bb,
           0x1508407, 0x15084c2, 0x1508509, 0x150851d, 0x1508520, 0x1508906, 0x1508918,
           0x150891b, 0x1508a57, 0x1508a5b, 0x1509d8d, 0x1509da0, 0x150a0ab, 0x150a3e2, 0x154ce54,
           0x154ce59, 0x154cfb6, 0x154cfb8, 0x154cfbe, 0x154cfc6, 0x154cfcc, 0x154cfcf):
    i = code[va]
    print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

for va, offset in [(0x150c079, 4), (0x150a1c0, 1), (0x1509f7c, 3),
                   (0x154a6c4, 3), (0x1509f63, 4), (0x1509e9b, 4), (0x1509f76, 2),
                   (0x1508028, 1), (0x1508036, 1), (0x1508046, 0), (0x1508090, 1),
                   (0x15080b7, 2), (0x1508220, 0), (0x1508906, 1), (0x1509da0, 1),
                   (0x150a3e2, 2), (0x154ce59, 1), (0x154cfb8, 1)]:
    raw = bytearray(code[va].bytes)
    raw[offset] ^= 1
    edit = next(decoder.disasm(raw, va))
    try:
        check(code | {va: edit})
    except AssertionError:
        print(f"rejected {va:x} {raw.hex()} {edit.mnemonic} {edit.op_str}")
    else:
        raise AssertionError(f"missed edit at {va:x}")
