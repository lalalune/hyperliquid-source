"""Static #115 reserve request check. Run from the repository root without -O."""
import hashlib
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("enable assertions")
packet = Path(__file__).resolve().parent
source = Path("src/node115-bole-reserve-reply/lib.rs")
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
print("RE-011 #3918 node #115", digest)
print("lib.rs", hashlib.sha256(source.read_bytes()).hexdigest())
print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
with target.open("rb") as file:
    elf = ELFFile(file)

    def read(va, size, name):
        section = elf.get_section_by_name(name)
        off = va - section["sh_addr"]
        assert 0 <= off <= section["sh_size"] - size
        file.seek(section["sh_offset"] + off)
        return file.read(size)

    reloc = {slot: dest for slot, kind, dest in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if kind == 8}
    assert reloc[0x646e758] == 0x38e64b0
    assert read(0x646e740, 20, ".data.rel.ro") == (0x812).to_bytes(20, "big")
    print("0812 RELATIVE 646e758 -> 38e64b0")
    mask = read(0x454f90, 16, ".rodata")
    assert read(0x79ffb0, 8, ".rodata") == b"(uint64)"
    for fde, start, end in [
        (0x121fbe4, 0x38e64b0, 0x38e6d3f), (0xe32aac, 0x3897200, 0x389733e),
        (0x1219a4c, 0x3898f30, 0x3899017), (0xe00d60, 0x36a08b0, 0x36a09e8),
        (0xe00dac, 0x36a09f0, 0x36a0b25), (0xe00df8, 0x36a0b30, 0x36a0d72),
    ]:
        _, back, delta, size = struct.unpack("<IIiI", read(fde, 16, ".eh_frame"))
        cie = fde + 4 - back
        # zR or zPLR, R = DW_EH_PE_pcrel | DW_EH_PE_sdata4
        pos = {0xca6ed8: 16, 0x103d604: 24}[cie]
        assert read(cie + pos, 1, ".eh_frame") == b"\x1b"
        assert fde + 8 + delta == start and start + size == end
        code = read(start, size, ".text")
        body = {i.address: i for i in md.disasm(code, start)}
        assert sum(i.size for i in body.values()) == size
        for i in body.values():
            if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
                dest = i.operands[0].imm
                assert not start <= dest < end or dest in body
        print(f"FDE {fde:x} {start:x}..{end:x} {size} bytes {len(body)} instructions")
        ins.update(body)


def imm(pc):
    operand = ins[pc].operands[-1]
    assert operand.type == capstone.CS_OP_IMM
    return operand.imm


def rip(pc):
    i = ins[pc]
    assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
    return pc + i.size + i.operands[-1].mem.disp


for pc, op, dest in [
    (0x38e64cb, "ja", 0x38e64e7), (0x38e64e5, "jbe", 0x38e6511),
    (0x38e6524, "call", 0x3897200), (0x38e6530, "jne", 0x38e65d7),
    (0x38e653f, "jae", 0x38e6699), (0x38e66b4, "call", 0x46de430),
    (0x3897228, "ja", 0x3897232), (0x38972b3, "jne", 0x38972e9),
    (0x38972c6, "jae", 0x38972e9), (0x38972cb, "jne", 0x38972e9),
    (0x38972f3, "call", 0x3898f30), (0x38972fd, "je", 0x38972cd),
    (0x38e6830, "call", 0x36a0b30), (0x38e6845, "call", 0x36a08b0),
]:
    assert ins[pc].mnemonic == op and imm(pc) == dest
assert reloc[rip(0x38e686a)] == 0x36a09f0
assert rip(0x3897281) == 0x454f90 and rip(0x3898fac) == 0x79ffb0
assert ins[0x38972d2].mnemonic == "bswap"
assert imm(0x38972d9) == imm(0x38e652e) == imm(0x38972f8) == 12
assert imm(0x389722a) == 1 and imm(0x3898fbf) == 0
for lo, hi in [(0x38e64c4, 0x38e64fc), (0x38e6511, 0x38e655c),
               (0x38e6665, 0x38e66bb), (0x3897224, 0x38972ff),
               (0x3898fac, 0x3898fc3), (0x38e6830, 0x38e6835),
               (0x38e6845, 0x38e684a), (0x38e686a, 0x38e6870)]:
    for pc, i in ins.items():
        if lo <= pc < hi:
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def classify(data, gas, count, blend=mask):
    n = len(data)
    charge = imm(0x38e64db) + n + (n << imm(0x38e64d3))
    if n > imm(0x38e64c4) or charge > gas:
        return "gas"
    if n <= imm(0x3897224):
        return "invalid"
    # punpcklbw vs psrlw, pand/pandn, por, packuswb, punpcklqdq.
    # Each candidate lane is already in 0..255.
    lanes = [(data[j] & m) | (data[2*j+1] & ~m)
             for j, m in enumerate(struct.unpack("<8H", blend))]
    lanes += data[16:24]
    eq = sum((v == 0) << j for j, v in enumerate(lanes))
    rax = int.from_bytes(data[7:15], "little")
    low = imm(0x38972b5)
    if eq ^ imm(0x38972ad) or rax >= low + 1 or rax & low:
        return "invalid"
    token = int.from_bytes(data[24:32], "big")
    return f"range {token}" if token >= count else f"ok {token} {charge}"


maximum = 2**64 - 1
cases = [(bytes(n), gas, 1) for n in range(2002)
         for gas in (999 + 33*n, 1000 + 33*n)]
for token in [0, 1, 0x102030405060708, 2**63-1, 2**63, maximum-1, maximum]:
    for count in sorted({0, token, min(token+1, maximum), maximum}):
        for n in (32, 33, 64, 2000, 2001):
            cases.append((token.to_bytes(32, "big") + b"\xff"*(n-32), maximum, count))
for bit in range(256):
    cases.append(((1 << bit).to_bytes(32, "big"), 2056, maximum))
expected = [classify(*row) for row in cases]
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libreserve.rlib"
    probe = Path(tmp) / "probe"
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    subprocess.run([*rust, "--crate-name=node115_bole_reserve_reply",
                    "--crate-type=rlib", source, "-o", lib], check=True)
    subprocess.run([*rust, packet / "probe.rs", "--extern",
                    f"node115_bole_reserve_reply={lib}", "-o", probe], check=True)
    rows = "".join(f"{gas} {count} {data.hex()}\n" for data, gas, count in cases)
    actual = subprocess.check_output([probe], input=rows, text=True).splitlines()
for j, (want, got) in enumerate(zip(expected, actual, strict=True)):
    assert got == want, (j, want, got)
print("Rust vs static branch model", len(actual), Counter(x.split()[0] for x in actual))
# Corrupt input byte 15 and independently corrupt the final SIMD selector.
bad = bytes(15) + b"\x80" + bytes(16)
assert actual[cases.index((bad, 2056, maximum))] == "invalid"
mutant = mask[:14] + b"\xff\xff"
diffs = sum(classify(*row, mutant) != got for row, got in zip(cases, actual))
assert diffs == 8
print("mask", mask.hex(), "byte 15 high bit rejected; changed mask mismatches", diffs)
