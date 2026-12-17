"""Static #115 LSDA and cleanup CFG comparison. Run from repository root."""
import hashlib
from io import BytesIO
from itertools import product
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

BASE = 0x57c6530
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = Path(__file__).resolve().parent
SRC = Path("src/node115-owned-db-open")
with open("artifacts/node/115/hl-node", "rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
    f.seek(0)
    elf = ELFFile(f)

    def read(addr, size):
        f.seek(next(elf.address_offsets(addr, size)))
        data = f.read(size)
        assert len(data) == size
        return data

    rel = {a: v for a, t, v in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
    # zPLR with PC-relative signed 32-bit LSDA and initial location.
    fde = 0x1376ac8
    size, back, pc, span, aug, delta = struct.unpack("<IIiIBi", read(fde, 21))
    cie = fde + 4 - back
    assert read(cie + 8, 6) == b"\x01zPLR\0" and read(cie + 23, 2) == b"\x1b\x1b"
    assert (size, fde + 8 + pc, span, aug) == (80, BASE, 2948, 4)
    lsda = fde + 17 + delta
    assert lsda == 0x3cd9d8
    table = BytesIO(read(lsda, 224))
    body = read(BASE, span)
    caller = read(0x543e5b0, 451)


def uleb():
    value = 0
    for shift in range(0, 64, 7):
        byte = table.read(1)[0]
        value |= (byte & 127) << shift
        if byte < 128:
            return value
    raise ValueError("oversize ULEB")


assert table.read(2) == b"\xff\x9b"
assert uleb() == 220 and table.read(1)[0] == 1 and uleb() == 212
rows = []
end = table.tell() + 212
while table.tell() < end:
    start, length, pad, action = [uleb() for _ in range(4)]
    rows.append((BASE + start, BASE + start + length, BASE + pad if pad else 0, action))
assert len(rows) == 36 and table.tell() == end
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(data, start):
    result = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in result.values()) == len(data)
    return result


def target(i):
    assert i.mnemonic == "call"
    op = i.operands[0]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    assert i.reg_name(op.mem.base) == "rip"
    return rel[i.address + i.size + op.mem.disp]


print("RE-009 #3910 Linux x86-64 #115", SHA)
print("capstone", cs.__version__, "pyelftools", elftools.__version__,
      subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
xref = decode(caller, 0x543e5b0)[0x543e63e]
assert target(xref) == BASE
print(f"{xref.address:x} {xref.bytes.hex()} call {BASE:x} FDE {fde:x} span {span} LSDA {lsda:x}")
code = decode(body, BASE)
sites = {
    0x57c683b: 0x5b9ae60, 0x57c684e: 0x141ca00, 0x57c686c: 0x141e960,
    0x57c68f1: 0x141e3a0, 0x57c6978: 0x5c8f4c0, 0x57c69b4: 0x5828940,
}
pads = {}
for site, dest in sites.items():
    i = code[site]
    assert target(i) == dest
    [(a, b, pad, action)] = [r for r in rows if r[0] <= site < r[1]]
    assert action == 0 and pad in code and site + i.size == b
    pads[site] = pad
    print(f"{site:x} {i.bytes.hex()} call {dest:x} [{a:x},{b:x}) -> {pad:x}")

# Interpret only the reached cleanup instructions. Treat stack addresses as
# symbolic offsets and collapse each reference decrement to one release.
effects = {
    0x52487b0: (0x128, "DropOpenScratch"),
    0x57e5320: (0x60, "DropRetained"),
    0x57e55a0: (0x148, "DropDescriptors"),
    0x5d35930: ("options", "Outer(DestroyOptions)"),
    0x57e2fe0: (0x78, "Outer(DropOptionsRecord)"),
    0x57e2c00: (0x18, "Outer(DropBlockOptions)"),
    0x5c414a0: (0x30, None),
    0x1697d00: (0x58, None),
}
visited = set()


def trace(insns, site, n=0, input_size=0, last=()):
    stack = {0xa0: input_size, 0xa8: "NulInput", 0xf0: n, 8: "CString",
             0x10: n, 0x98: "options", 0x30: "Cache", 0x58: "Directory"}
    regs = {"rax": "exception", "r14": "ConvertedPath"}
    pc = pads[site]
    result = []
    for _ in range(80):
        visited.add(pc)
        i = insns[pc]
        pc += i.size
        m, args = i.mnemonic, i.op_str
        if m == "jmp":
            pc = i.operands[0].imm
        elif m in ("je", "jne", "jle"):
            if {"je": cond == 0, "jne": cond != 0, "jle": cond <= 0}[m]:
                pc = i.operands[0].imm
        elif m == "mov" and args == "byte ptr [rax], 0":
            assert regs["rax"] == "CString"
            result.append("ClearFirstByte")
        elif m in ("mov", "lea"):
            dst, src = i.operands
            if src.type == cs.CS_OP_MEM:
                assert i.reg_name(src.mem.base) == "rsp"
                value = src.mem.disp if m == "lea" else stack[src.mem.disp]
            elif src.type == cs.CS_OP_IMM:
                value = src.imm
            else:
                value = regs[i.reg_name(src.reg)]
            regs[i.reg_name(dst.reg)] = value
        elif m == "test" and args in ("rsi, rsi", "bpl, bpl"):
            v = regs[args.split(",")[0]]
            cond = v - (1 << 64) if v >= 1 << 63 else v
        elif m == "cmp" and args == "qword ptr [rsp + 0x10], 0":
            cond = stack[0x10]
        elif m == "lock dec":
            owner = regs[i.reg_name(i.operands[0].mem.base)]
            result.append(f"Outer(Release{owner})")
            cond = 0 if owner in last else 1
        elif m == "xor" and args == "edx, edx":
            regs["edx"] = 0
        elif m == "call":
            dest = target(i)
            if dest == 0x63f0a50:
                assert regs["rdi"] == "exception"
                return "[" + ", ".join(result) + "]"
            if dest == 0x635de30:
                assert regs.pop("edx") == 0
                result.append(f"Free{regs['rdi']}({regs['rsi']})")
            else:
                arg, event = effects[dest]
                assert regs["rdi"] == arg
                if event:
                    result.append(event)
        else:
            raise ValueError((hex(i.address), m, args))
    raise ValueError("no resume")


sizes = [0, 1, 17, 1 << 63, (1 << 64) - 1]
cases = [(0x57c683b,), (0x57c684e,)]
for n in sizes:
    cases.extend((s, n) for s in (0x57c686c, 0x57c6978, 0x57c69b4))
    cases.extend((0x57c68f1, n, v) for v in sizes)

with tempfile.TemporaryDirectory(dir="work") as temp:
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "-j2",
                    "--release", "--manifest-path", SRC / "core-unwind/Cargo.toml",
                    "--target-dir", temp], check=True)
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", PACKET / "probe.rs",
                    "-L", "dependency=" + temp + "/release/deps",
                    "--extern", "node115_core_unwind=" + temp + "/release/libnode115_core_unwind.rlib",
                    "-o", temp + "/probe"], check=True)
    actual = subprocess.check_output([temp + "/probe"], text=True).splitlines()
for cache, directory in product((False, True), repeat=2):
    last = {name for name, flag in [("Cache", cache), ("Directory", directory)] if flag}
    for case, observed in zip(cases, actual, strict=True):
        expected = trace(code, *case, last=last)
        assert observed == expected, (case, observed, expected)
for addr in sorted(visited):
    i = code[addr]
    suffix = f" -> {target(i):x}" if i.mnemonic == "call" else ""
    print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}{suffix}")
print(len(cases), "Rust traces agree with all four last-reference combinations")
for case in cases[:5] + [(0x57c68f1, 17, 1), (0x57c69b4, 17)]:
    print(hex(case[0]), case[1:], trace(code, *case))

# Change the real short JLE to JE, preserving its destination.
bad = bytearray(body)
off = 0x57c6f99 - BASE
assert bad[off] == 0x7e
bad[off] = 0x74
mutant = decode(bad, BASE)
differences = [case for case, got in zip(cases, actual, strict=True) if trace(mutant, *case) != got]
assert len(differences) == 12
print("57c6f99 JLE -> JE rejected:", len(differences), "mismatches")
print("first", differences[0], trace(mutant, *differences[0]))
