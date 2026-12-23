"""Static ELF checks and comparison with the independent Rust test output."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
from capstone.x86 import X86_REG_RSP, X86_REG_RBX

root = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(root / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = (root / "artifacts/node/115/hl-node").read_bytes()


def check(ok, label):
    if not ok:
        raise ValueError(label)


check(sha256(image).hexdigest() == pin, "digest")
print(pin, "Capstone", cs.__version__, "Python", sys.version.split()[0])
secs = sections(image)


def read(va, size, section=".text"):
    s, = [s for s in secs if s["name"] == section]
    i = va - s["address"]
    check(0 <= i <= s["size"] - size, "bounds")
    off = s["offset"] + i
    return image[off:off + size]


D, W, C = 0x2bdbaa0, 0x2392200, 0x2c76380
extents = [(D, 0x2bdcb65), (W, 0x2392308), (C, 0x2c766dc)]
frames = eh_frame_records(image, secs)[1]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}


def decode(start, data):
    ops = list(md.disasm(data, start))
    check(sum(i.size for i in ops) == len(data), "decode")
    return {i.address: i for i in ops}


for start, end in extents:
    f, = [f for f in frames if f["start"] == start]
    check(f["end"] == end, "extent")
    data = read(start, end - start)
    print("FDE %x [%x,%x) sha256" % (f["fde"], start, end), sha256(data).hexdigest())
    ins.update(decode(start, data))

table = 0x60a360
arm = table + struct.unpack("<i", read(table + 19 * 4, 4, ".rodata"))[0]
check(arm == 0x2bdc64d, "table")
print("table[19] 0x60a3ac ->", hex(arm))


def lanes(code, begin, end, src, dest, count):
    regs, copies = {}, []
    pc = begin
    while pc < end:
        i = code[pc]
        check(i.mnemonic == "movaps", "lane opcode")
        a, b = i.operands
        if b.type == cs.CS_OP_MEM:
            check(b.mem.base == X86_REG_RSP and not b.mem.index, "load")
            regs[a.reg] = b.mem.disp - src
        else:
            check(a.mem.base == X86_REG_RBX and not a.mem.index, "store")
            copies.append((regs.pop(b.reg), a.mem.disp - dest))
        pc += i.size
    check(pc == end and not regs and sorted(copies) ==
          [(n, n) for n in range(0, count * 16, 16)], "lane mapping")


def verify(code):
    def expect(pc, text):
        i = code[pc]
        check((i.mnemonic + " " + i.op_str).strip() == text, hex(pc))

    for pc, text in {
        arm: "add r12, 8", 0x2bdc662: "lea rdi, [rsp + 0x70]",
        0x2bdc66a: "mov rsi, r12", 0x2bdc670: "call 0x2392200",
        0x2bdc675: "jmp 0x2bdc94e", 0x2bdc954: "je 0x2bdc996",
        0x2bdca06: "ret", W+0x11: "mov rbx, rdi",
        W+0x14: "mov r14, qword ptr [rsi + 0x10]",
        W+0x18: "cmp r14, 0x65", W+0x1c: "jb 0x239222d",
        W+0x1e: "mov word ptr [rbx + 0x10], 0x158",
        W+0x24: "mov qword ptr [rbx + 0x18], rsi", W+0x28: "jmp 0x23922e2",
        W+0x2d: "test r14, r14", W+0x30: "je 0x2392268",
        W+0x48: "je 0x23922fa", W+0x66: "jmp 0x239226e",
        W+0x7d: "lea rdi, [rsp + 0x20]", W+0x8d: "call 0x2c76380",
        W+0x92: "cmp word ptr [rsp + 0x20], 0x1a2", W+0x99: "jne 0x23922a0",
        W+0x9b: "mov byte ptr [rbx], 0xe", W+0x9e: "jmp 0x23922e5",
        W+0xe2: "mov byte ptr [rbx], 0xf", W+0xf9: "ret",
        C+0x21: "je 0x2c76406", C+0x23: "mov ax, 0xe2",
        C+0x27: "cmp r13, 0x14", C+0x2b: "ja 0x2c76437",
        C+0x31: "mov ax, 0xe3", C+0x35: "cmp r13, 3", C+0x39: "jb 0x2c76437",
        0x2c76413: "call 0x2dcd870", 0x2c7658c: "mov ax, 0xe4",
        0x2c76685: "call 0x2dbff30", 0x2c766b1: "mov word ptr [rbx], 0x1a2",
    }.items():
        expect(pc, text)
    lanes(code, W+0xa0, W+0xe2, 32, 16, 7)
    lanes(code, 0x2bdc996, 0x2bdc9f2, 112, 0, 8)


verify(ins)
for pc, i in ins.items():
    if (arm <= pc < arm+45 or W <= pc < W+264 or 0x2bdc94e <= pc <= 0x2bdca06
            or C+0x1a <= pc < C+0x3b or pc in (0x2c76413, 0x2c7658c, 0x2c76685, 0x2c766b1)):
        print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

for pc, old, new, reason in [(W+0x18, 101, 100, hex(W+0x18)),
                             (0x2bdc9eb, 16, 32, "lane mapping")]:
    raw = bytearray(ins[pc].bytes)
    check(raw[-1] == old, "mutation site")
    raw[-1] = new
    try:
        verify(ins | decode(pc, bytes(raw)))
    except ValueError as exc:
        check(str(exc) == reason, "unexpected rejection")
        print(f"rejected {pc:x} {raw.hex()} ({reason})")
    else:
        raise ValueError("mutation survived")

crate = root / "src/node115-display-name-state"
log = subprocess.check_output([
    "cargo", "+1.95.0", "test", "-j2", "--locked", "--offline", "--manifest-path",
    str(crate / "Cargo.toml"), "--test", "nested", "--", "--nocapture"
], text=True, cwd=root)
actual = [line for line in log.splitlines() if line.startswith("reply ")]


def imm(pc):
    return ins[pc].operands[-1].imm


# Fixture equalities are premises from nested.rs. Derive cutoffs and codes from ELF.
expected = []
for length, equal in [(100, False), (101, False), (102, False), (21, False),
                      (2, False), (3, True), (5, True), (20, False),
                      (0, False), (0, False), (3, False)]:
    if length >= imm(W+0x18):
        word = imm(W+0x1e)
    elif length > imm(C+0x27):
        word = imm(C+0x23)
    elif 0 < length < imm(C+0x35):
        word = imm(C+0x31)
    elif equal:
        word = imm(0x2c7658c)
    else:
        word = imm(0x2c766b1)
    success = word == imm(W+0x92)
    tag = imm(W+0x9b if success else W+0xe2)
    expected.append(f"reply {length} {tag} {'-' if success else hex(word)}")
print(*actual, sep="\n")
check(actual == expected, f"expected {expected}")
print("PASS 11 Rust replies vs static predicates, 7+8 lanes, 2 corruptions")
