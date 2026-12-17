"""Static #115 flat history proof. Run at repository root."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from capstone.x86 import X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SRC = Path("src/node115-validator-snapshot-publication")
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def check(ok, label):
    if not ok:
        raise ValueError(label)


def read(section, va, size):
    off = va - section["sh_addr"]
    check(0 <= off <= section["sh_size"] - size, "section extent")
    return section.data()[off:off + size]


def decode(start, data):
    ops = {i.address: i for i in md.disasm(data, start)}
    check(sum(i.size for i in ops.values()) == len(data), "partial decode")
    for i in ops.values():
        if i.group(CS_GRP_JUMP):
            dest = i.operands[0]
            check(dest.type == CS_OP_IMM and dest.imm in ops, hex(i.address))
    return ops


def body(elf, fde, start, end):
    frame = elf.get_section_by_name(".eh_frame")
    # zPLR CIE, R=0x1b: signed 4-byte PC-relative initial location.
    size, back, delta, span = unpack_from("<IIii", read(frame, fde, 16))
    cie = fde + 4 - back
    check(size == 80 and cie == 0x103d604, "FDE header")
    header = read(frame, cie, 25)
    check(header[8:15] == b"\x01zPLR\0\x01" and header[24] == 0x1b, "CIE")
    check((fde + 8 + delta, span) == (start, end - start), "FDE range")
    data = read(elf.get_section_by_name(".text"), start, span)
    ops = decode(start, data)
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {span}B {len(ops)} instructions")
    return ops


def mapping(ops):
    # Propagate byte indices through the two move-only regions. No target
    # memory or instructions are run. Unknown stack bytes cannot satisfy this.
    mem = {"rdx": list(range(56)), "rsp": [None]*56, "rbx": [None]*56}
    regs = {}

    def location(i, op):
        check(op.type == X86_OP_MEM, "memory operand")
        base = i.reg_name(op.mem.base)
        index = i.reg_name(op.mem.index)
        check(index == ("rax" if base == "rdx" else None), "row index")
        check(op.mem.scale == 1 and 0 <= op.mem.disp <= 56 - op.size, "bounds")
        return mem[base], slice(op.mem.disp, op.mem.disp + op.size)

    for a, i in ops.items():
        if not (0x3ceb41f <= a < 0x3ceb445 or 0x3ceb516 <= a < 0x3ceb541):
            continue
        check(i.mnemonic in ("mov", "movaps", "movups"), "copy")
        dst, src = i.operands
        check(dst.size == src.size, "width")
        if dst.type == X86_OP_REG:
            buf, region = location(i, src)
            regs[dst.reg] = buf[region]
        else:
            buf, region = location(i, dst)
            buf[region] = regs[src.reg]
    check(mem["rbx"] == list(range(56)), "row permutation")


def validate(ops):
    for va, expected in [
        (0x36caf07, "cmp qword ptr [rbx + 0x18], 0x3e9"),
        (0x36caf32, "jbe 0x36cb13c"), (0x36caf48, "jne 0x36cafa0"),
        (0x36cafb3, "imul rax, rcx, 0x38"), (0x36cafcc, "jb 0x36cb04f"),
        (0x36cb055, "call 0x3ceb2f0"), (0x3ceb31a, "jno 0x3ceb3e3"),
        (0x3ceb3ea, "je 0x3ceb4b4"), (0x3ceb402, "cmovae r8, rcx"),
        (0x3ceb41b, "imul rax, rsi, 0x38"), (0x3ceb445, "jmp 0x3ceb516"),
        (0x3ceb4b4, "inc r12"), (0x3ceb4bc, "jmp 0x3ceb516"),
    ]:
        i = ops[va]
        check(f"{i.mnemonic} {i.op_str}" == expected, expected)
    mapping(ops)


with open("artifacts/node/115/hl-node", "rb") as stream:
    check(sha256(stream.read()).hexdigest() == PIN, "target")
    print("node115", PIN)
    elf = ELFFile(stream)
    ops = body(elf, 0x11efff0, 0x36cab90, 0x36cb1ac)
    ops.update(body(elf, 0x124fc2c, 0x3ceb2f0, 0x3ceb599))
validate(ops)
ranges = [(0x36caf07, 0x36caf4a), (0x36cafa0, 0x36cafd7),
          (0x36cb04f, 0x36cb074), (0x3ceb2f0, 0x3ceb320),
          (0x3ceb3e3, 0x3ceb44a), (0x3ceb4b4, 0x3ceb4be),
          (0x3ceb516, 0x3ceb556)]
lines = [f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip()
         for a, i in ops.items() if any(lo <= a < hi for lo, hi in ranges)]
trace = "\n".join(lines) + "\n"
check(trace == (HERE / "flat.asm").read_text(), "raw trace")
print("raw instructions", len(lines), "output byte indices 0..55 in order")
for va, pos, value, reason in [(0x3ceb402, 2, 0x47, "cmovae r8, rcx"),
                               (0x36cafcc, 1, 0x86, "jb 0x36cb04f"),
                               (0x3ceb43b, -1, 0x28, "row permutation")]:
    data = bytearray(ops[va].bytes)
    data[pos] = value
    bad, = md.disasm(bytes(data), va)
    try:
        validate(ops | {va: bad})
    except ValueError as exc:
        check(str(exc) == reason, "unexpected rejection")
        print(f"rejected {va:#x} {data.hex()} {bad.mnemonic} {bad.op_str}: {reason}")
    else:
        raise ValueError("accepted mutation")
for path in [SRC / "flat_history.rs", SRC / "tests/flat_history.rs"]:
    print(sha256(path.read_bytes()).hexdigest(), path)
for flags in [[], ["--release"]]:
    cmd = ["cargo", "+1.95.0", "test", "--locked", "--offline", "-j2",
           "--manifest-path", str(SRC / "Cargo.toml"), *flags]
    print(" ".join(cmd))
    result = subprocess.run(cmd, check=True, stdout=subprocess.PIPE, text=True)
    for line in result.stdout.splitlines():
        if line.startswith(("test ", "test result")):
            print(line)
