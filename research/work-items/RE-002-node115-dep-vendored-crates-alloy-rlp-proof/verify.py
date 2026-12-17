"""Static #115 caller checks and independent public-source boundary replay."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

import capstone
import elftools
from capstone.x86 import X86_REG_RIP
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

build = Path(sys.argv[1])
target = Path("artifacts/node/115/hl-node")
digest = hashlib.file_digest(target.open("rb"), "sha256").hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(target.open("rb"))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
eh = elf.get_dwarf_info().eh_frame_sec
frames = CallFrameInfo(eh.stream, eh.size, eh.address, elf.get_dwarf_info().structs, True)
rela = elf.get_section_by_name(".rela.dyn")
records = list(struct.iter_unpack("<QQq", rela.data()))
relative = {a: v for a, k, v in records if k == 8}
symbols = elf.get_section(rela["sh_link"])
assert [symbols.get_symbol(k >> 32).name for a, k, v in records
        if a == 0x64df508 and k & 0xffffffff == 6] == ["memcpy"]


def read(section, addr, size):
    sec = elf.get_section_by_name(section)
    off = addr - sec["sh_addr"]
    assert 0 <= off <= sec["sh_size"] - size
    elf.stream.seek(sec["sh_offset"] + off)
    return elf.stream.read(size)


def body(start, fde, size):
    frame = frames._parse_entry_at(fde - eh.address)
    assert (frame["initial_location"], frame["address_range"]) == (start, size)
    raw = read(".text", start, size)
    code = {i.address - start: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in code.values()) == size
    for i in code.values():
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].imm - start in code
    print(f"FDE {fde:#x} {start:#x}+{size} insns={len(code)}", hashlib.sha256(raw).hexdigest())
    return raw, code


def destination(i):
    op = i.operands[-1]
    if op.type == capstone.CS_OP_IMM:
        assert i.mnemonic == "call" and i.imm_size == 4
        return op.imm
    assert op.mem.base == X86_REG_RIP and i.disp_size == 4
    return i.address + i.size + i.disp


def compare(raw, code):
    # Only for comparing the three native instantiations to each other.
    norm = bytearray(raw)
    refs = {}
    for off, i in code.items():
        if i.mnemonic == "call" or X86_REG_RIP in i.regs_access()[0]:
            refs[off] = destination(i)
            pos = off + (i.disp_offset or i.imm_offset)
            norm[pos:pos+4] = bytes(4)
    print("refs", " ".join(f"{k:x}->{v:x}" for k, v in refs.items()))
    return norm, refs


def location(code, off, slot, path, line, col):
    lea, call = code[off], code[off+7]
    assert lea.mnemonic == "lea" and lea.op_str.startswith("rdi, ") and destination(lea) == slot
    assert call.mnemonic == "call" and destination(call) == 0x64df520
    assert relative[0x64df520] == 0x1681da0
    n, row, column = struct.unpack("<QII", read(".data.rel.ro", slot+8, 16))
    assert (row, column) == (line, col)
    name = read(".rodata", relative[slot], n).decode()
    assert name == "/home/ubuntu/hl/code_Mainnet/z_vendor/" + path
    crate, file = path.split("/", 1)
    version = "0.3.16" if crate == "alloy-rlp" else "2.1.1"
    source = (build / f"{crate}-{version}" / file).read_text().splitlines()[line-1]
    assert len(source) - len(source.lstrip()) + 1 == col
    print(f"{lea.address:#x} slot={slot:#x} {path}:{line}:{col}", source.strip())


def sequence(code, off, expected):
    for want in expected.split(";"):
        i = code[off]
        got = f"{i.mnemonic} {i.op_str}"
        assert got == want, (hex(i.address), got, want)
        off += i.size


def check_header(code, start):
    sequence(code, 0x18, "bsr rcx, rax;xor ecx, 0x38;shr ecx, 3;mov edx, 9;sub rdx, rcx;"
             "cmp rax, 0x38;mov r15d, 1;cmovae r15, rdx;add r15, rax;"
             f"jb {start+0x1cc:#x};cmp r15, -1;je {start+0x1d9:#x};inc r15")
    sequence(code, 0xc3, "mov byte ptr [rax + rcx], 4;inc rcx;mov qword ptr [rsp + 0x10], rcx;mov rdi, r14")
    sequence(code, 0xd8, f"mov r15, rax;cmp rax, 0x38;jae {start+0x107:#x}")
    sequence(code, 0xf0, "or r15b, 0xc0;mov rax, qword ptr [rsp + 8];"
             "mov byte ptr [rax + rsi], r15b;inc rsi;mov qword ptr [rsp + 0x10], rsi;"
             f"jmp {start+0x158:#x}")
    sequence(code, 0x107, "mov rax, r15;bswap rax;mov qword ptr [rsp + 0x18], rax")
    sequence(code, 0x121, "bsr rax, r15;xor eax, 0x38;shr eax, 3;mov edx, 8;sub rdx, rax;"
             "add rax, rsp;add rax, 0x18;lea ecx, [rdx - 9];mov rdi, qword ptr [rsp + 8];"
             "mov byte ptr [rdi + rsi], cl;inc rsi;mov qword ptr [rsp + 0x10], rsi;"
             "mov rdi, rsp;mov rsi, rax")


_, length = body(0x1428d10, 0xca7b08, 931)
body(0x1428460, 0xca7ab8, 2212)
for site, dest in [(0x1428f97, 0x142908c), (0x142902e, 0x142908c), (0x1429062, 0x14290a6)]:
    sequence(length, site-0x1428d10, f"jb {dest:#x}")
sequence(length, 0x330, "bsr rax, rcx;xor eax, 0x38;shr eax, 3;mov edx, 9;sub rdx, rax;"
         "cmp rcx, 0x38;mov eax, 1;cmovae rax, rdx;add rax, rcx")
location(length, 0x37c, 0x63f47a0, "alloy-rlp/src/encode.rs", 409, 9)
location(length, 0x396, 0x63f4788, "alloy-rlp/src/encode.rs", 354, 5)
assert relative[0x64df8b8] == 0x1428d10 and relative[0x64df8a8] == 0x1428460
print("GOT 64df8b8->1428d10 64df8a8->1428460 64df520->1681da0 64df508->memcpy")
baseline = None
for start, fde, helper_fde in [(0x172e060, 0x107bc24, 0xccadac),
                               (0x2986a70, 0x115fc7c, 0xd78de4),
                               (0x59f9d70, 0x13a0430, 0xfc5bec)]:
    raw, code = body(start, fde, 533)
    check_header(code, start)
    norm, refs = compare(raw, code)
    assert len(refs) == 17
    assert all(code[k].mnemonic == "call" for k in (0x12, 0xd2, 0x153, 0x165))
    assert refs[0x12] == refs[0xd2] == 0x64df8b8 and refs[0x165] == 0x64df8a8
    location(code, 0x1cc, 0x63f47b8, "alloy-rlp/src/header.rs", 170, 9)
    location(code, 0x1d9, 0x63f4740, "alloy-consensus/src/transaction/eip7702.rs", 246, 9)
    helper, ins = body(refs[0x153], helper_fde, 106)
    copy, links = compare(helper, ins)
    assert len(links) == 2
    assert links[0x2c] == 0x64df508 and links[0x5c] == refs[0xb4] == refs[0x19b] == refs[0x1bd]
    if baseline is None:
        baseline = norm, copy
    assert (norm, copy) == baseline

bad = bytearray(raw)
assert bad[0xde] == 56
bad[0xde] = 55
try:
    check_header({i.address-start: i for i in md.disasm(bad, start)}, start)
except AssertionError as err:
    print("rejected corrupt threshold", err)
else:
    raise AssertionError("accepted corrupt cmp")

probe = ELFFile((build / "probe.o").open("rb")).get_section_by_name(".text.typed").data()
print("independent object", len(probe), "target", len(raw), "first raw diff",
      next(i for i, pair in enumerate(zip(probe, raw)) if pair[0] != pair[1]))
assert len(probe) != len(raw)

# Static translation of the checked BSR/XOR/SHR and BSWAP sequences.
maximum = 2**64 - 1
samples = sorted({0, 1, 54, 55, 56, 57, 127, 128, *range(maximum-11, maximum+1),
                  *(2**k+d for k in range(8, 64, 8) for d in (-1, 0, 1))})
lines = subprocess.check_output([build/"vectors", *map(str, samples)], text=True).splitlines()
for n, line in zip(samples, lines, strict=True):
    if n < 56:
        header = bytes([0xc0 | n])
    else:
        skip = ((n.bit_length()-1) ^ 0x38) >> 3
        header = bytes([(8-skip-9) & 255]) + n.to_bytes(8, "big")[skip:]
        assert len(header) == 9-skip
    size = len(header)+n
    total = str(size) if size <= maximum else "overflow"
    assert line == f"{n} {total} 04{header.hex()}"
    print(line)
print(len(samples), "vectors passed; list accumulation overflow rejected")
