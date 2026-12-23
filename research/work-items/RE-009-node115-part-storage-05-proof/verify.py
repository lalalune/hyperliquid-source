"""Run from repository root. Only the locally compiled Rust probe runs."""
import hashlib
import struct
import subprocess as sp
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
with target.open("rb") as stream:
    elf = ELFFile(stream)
    sections = [(s["sh_addr"], s.data()) for s in elf.iter_sections()
                if s.name in (".rodata", ".text", ".data.rel.ro", ".eh_frame")]
    reloc = {a: val for a, kind, val in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if kind == 8}


def read(a, n):
    for base, data in sections:
        if base <= a and a+n <= base+len(data):
            return data[a-base:a-base+n]
    raise ValueError(hex(a))


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}


def body(a, fde, size):
    # Check the actual pcrel/sdata4 record at the index coordinate.
    length, back, disp, span = struct.unpack("<IIiI", read(fde, 16))
    assert length >= 12 and read(fde+4-back+4, 4) == bytes(4)
    assert (fde+8+disp, span) == (a, size)
    code = list(md.disasm(read(a, size), a))
    assert sum(i.size for i in code) == size
    ins.update((i.address, i) for i in code)
    for i in code:
        if i.mnemonic.startswith("j") and i.operands[0].type == cs.CS_OP_IMM:
            assert a <= i.operands[0].imm < a+size and i.operands[0].imm in ins
    print(f"FDE {fde:#x} -> {a:#x}+{size} instructions={len(code)}")


def check(a, mnemonic, want=None):
    i = ins[a]
    assert i.mnemonic == mnemonic
    operand = i.operands[-1]
    if operand.type == cs.CS_OP_MEM and operand.mem.base == cs.x86.X86_REG_RIP:
        result = a+i.size+operand.mem.disp
    elif operand.type == cs.CS_OP_IMM:
        result = operand.imm
    else:
        result = i.op_str
    suffix = f" => {result:#x}" if i.disp and isinstance(result, int) else ""
    print(f"{a:x} {i.mnemonic} {i.op_str}{suffix}")
    assert want is None or result == want
    return result


def render(fmt, *args):
    # Short literal runs, default argument markers and terminator only.
    out = bytearray()
    while fmt:
        n, fmt = fmt[0], fmt[1:]
        if n == 0:
            assert not args and not fmt
            return bytes(out)
        if n == 0xc0:
            out.extend(args[0])
            args = args[1:]
        else:
            assert 0 < n < 128 and len(fmt) >= n
            out.extend(fmt[:n])
            fmt = fmt[n:]
    raise ValueError("unterminated format")


families = [
    ((0x1590700, 0x105467c), (0x1500470, 0xcb1168),
     (0x159abc0, 0xcb9258), (0x15ebba0, 0xcbc9f8)),
    ((0x4ee4e90, 0x13089cc), (0x57c41a0, 0xf92574),
     (0x4effa40, 0xf35c30), (0x5616320, 0xf87a0c)),
]
tables = []
for family in families:
    for pair, size in zip(family, (300, 293, 139, 19)):
        body(*pair, size)
    seed, visitor, helper, string = [x[0] for x in family]
    check(seed+41, "call", visitor)
    check(visitor+11, "ja", visitor+247)
    pool = check(visitor+248, "lea")
    count = check(visitor+255, "mov", 5)
    check(visitor+260, "mov", "rdi, rsi")
    check(visitor+263, "mov", "rsi, rdx")
    check(visitor+266, "mov", "rdx, r8")
    check(visitor+272, "call", helper)
    check(helper+14, "test", "rcx, rcx")
    check(helper+17, "jne", helper+63)
    check(helper+63, "mov", "qword ptr [rsp + 0x38], rdx")
    check(helper+68, "mov", "qword ptr [rsp + 0x40], rcx")
    check(helper+83, "lea", string)
    assert reloc[check(string+13, "jmp")] == 0x167fa70
    assert reloc[check(helper+105, "mov")] == 0x5c4f1a0
    outer = read(check(helper+117, "lea", 0x4365be), 34)
    check(helper+129, "call")
    names = [read(reloc[p], int.from_bytes(read(p+8, 8), "little"))
             for p in range(pool, pool+16*count, 16)]
    print(hex(pool), names, outer)
    tables.append(names)
assert tables[0] == tables[1]
body(0x5c4f1a0, 0xfdf0d0, 393)
body(0x5c4f120, 0xfdf080, 22)
body(0x167fa70, 0xcc2ec0, 1065)
assert reloc[check(0x5c4f130, "jmp")] == 0x167fa70
check(0x167fa88, "test", 0x18000000)
check(0x167fa8f, "je", 0x167fde0)
check(0x167fde7, "mov", "rcx, qword ptr [rcx + 0x18]")
check(0x167fdee, "mov", "rdx, r13")
check(0x167fdff, "jmp", "rcx")
check(0x5c4f1b5, "cmp", 1)
check(0x5c4f1bf, "cmp", 2)
check(0x5c4f1c5, "test", "r12, r12")
prefix = read(check(0x5c4f1d9, "lea"), check(0x5c4f1e0, "mov", 7))
check(0x5c4f203, "lea", 0x5c4f120)
quote = read(check(0x5c4f20f, "lea", 0x44617d), 6)
check(0x5c4f297, "shl", 4)
check(0x5c4f29b, "add", 16)
sep = read(check(0x5c4f2bc, "lea"), check(0x5c4f2b4, "mov", 2))
check(0x5c4f2d6, "lea", 0x5c4f120)
check(0x5c4f2e8, "lea", 0x44617d)
check(0x5c4f2ff, "add", 16)
check(0x5c4f309, "jne", 0x5c4f2b0)
print(prefix, quote, sep)

work = Path("work/storage05")
work.mkdir(parents=True, exist_ok=True)
rust = ["rustc", "+1.95.0", "--edition=2021"]
lib = work/"libvariant.rlib"
probe = work/"probe"
sp.run(rust+["--crate-type=rlib", "src/node115-indexed-artifact-variant/src/lib.rs",
             "-o", lib], check=True)
sp.run(rust+[Path(__file__).with_name("probe.rs"), "--extern",
             f"node115_indexed_artifact_variant={lib}", "-o", probe], check=True)
invalid = [b"", b"NodeMetadata\0", "é`\n".encode(), b"PublisherBinaryMetadatA",
           b"x"*11, b"x"*12, b"x"*23, b"x"*24]
actual = {s: sp.check_output([probe], input=s) for s in names+invalid}
for i, s in enumerate(names):
    assert actual[s] == str(i).encode()


def compare(table, separator):
    choices = prefix + separator.join(render(quote, n) for n in table)
    return sum(actual[s] != render(outer, s, choices) for s in invalid)


for table in tables:
    assert compare(table, sep) == 0
    corrupt = bytes([sep[0] ^ 1]) + sep[1:]
    assert compare(table, corrupt) == len(invalid)
    assert compare(table[::-1], sep) == len(invalid)
print("Rust", actual[invalid[2]])
print("5 successes, 8 diagnostics per pool; separator and reversed-order controls each rejected 8/8 per pool")
