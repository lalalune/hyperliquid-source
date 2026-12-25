"""Static quorum-line joins and comparison to the independently built child."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import platform
import struct
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("assertions required")
image = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(image).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
print("python", platform.python_version(), "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(BytesIO(image))
text = elf.get_section_by_name(".text")
ro = elf.get_section_by_name(".rodata")


def read(section, va, size):
    delta = va - section["sh_addr"]
    assert 0 <= delta <= section["sh_size"] - size
    off = section["sh_offset"] + delta
    return image[off:off + size]


owners = {0x5a04e40, 0x4e3a020, 0x50e6fe0, 0x537d7b0, 0x5077210,
          0x5073b20, 0x4e1c250, 0x2eabb50, 0x50a3510}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
seen = set()
for row in eh_frame_records(image)[1]:
    a, b = row["start"], row["end"]
    if a not in owners:
        continue
    assert a not in seen
    seen.add(a)
    body = read(text, a, b-a)
    block = {i.address: i for i in md.disasm(body, a)}
    assert sum(i.size for i in block.values()) == b-a
    edges = [i.operands[0].imm for i in block.values()
             if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM]
    assert all(t in block for t in edges if a <= t < b)
    print(f"FDE {a:x}-{b:x} insns={len(block)} direct-jumps={len(edges)}", sha256(body).hexdigest())
    ins.update(block)
assert seen == owners


def target(va):
    i = ins[va]
    op = i.operands[-1]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


for va, dest in {
    0x5a05c5e: 0x4e3a020, 0x4e3a15c: 0x50e6fe0, 0x50e702e: 0x537d7b0,
    0x537d7fc: 0x5077210, 0x537d821: 0x5073b20, 0x5073bf9: 0x4e1c250,
    0x4e1c260: 0x64e4d08, 0x5077279: 0x50a3510, 0x5073b89: 0x50a3510,
    0x4e1c28b: 0x50a3510, 0x50a36f3: 0x64df508, 0x50e70f0: 0x14c37f0,
}.items():
    assert ins[va].mnemonic == "call" and target(va) == dest
    print(f"{va:x} {ins[va].bytes.hex()} call/slot {dest:x}")

rela = elf.get_section_by_name(".rela.dyn")
slots = {}
for off, info, value in struct.iter_unpack("<QQq", rela.data()):
    if off in (0x64e13d8, 0x64e4d08, 0x64df508):
        assert off not in slots
        if off == 0x64df508:
            assert info & 0xffffffff == 6 and value == 0
            value = elf.get_section(rela["sh_link"]).get_symbol(info >> 32).name
        else:
            assert info == 8
        slots[off] = value
assert slots == {0x64e13d8: 0x946dcc, 0x64e4d08: 0x2eabb50, 0x64df508: "memcpy"}
assert target(0x50a3521) == 0x64e13d8
assert target(0x2eabb89) == target(0x2eabbaa) == 0x455d40

# Follow the no-escape loop and sufficient-capacity tail, including both
# successors of the scan limit and the source-preserving memcpy argument setup.
for va, dest in [(0x5077232, 0x5077253), (0x5073b42, 0x5073b63),
                 (0x50a3548, 0x50a36d2), (0x50a3561, 0x50a3540),
                 (0x50a36d5, 0x50a3700), (0x50a36e4, 0x50a370f),
                 (0x2eabc5a, 0x2eabc20)]:
    assert ins[va].group(cs.CS_GRP_JUMP) and target(va) == dest and dest in ins
    expected_branch = {0x50a36e4: "ja", 0x2eabc5a: "jne"}.get(va, "je")
    assert ins[va].mnemonic == expected_branch
# The scan advances RBP, leaving RSI pointing at the original slice.
for start, stop in [(0x50a3510, 0x50a3563), (0x50a36d2, 0x50a36f3)]:
    pc = start
    while pc < stop:
        i = ins[pc]
        assert not {"rsi", "esi", "si", "sil"}.intersection(
            i.reg_name(r) for r in i.regs_access()[1])
        pc += i.size
    assert pc == stop
for va, expected in {
    0x537d7e7: "lea rcx, [rbx + 0x20]", 0x537d81e: "mov rcx, rbx",
    0x507721e: "cmp byte ptr [rdi], 1", 0x507722e: "cmp byte ptr [rdi + 1], 1",
    0x5073b3e: "cmp byte ptr [rdi + 1], 1", 0x5073b37: "mov rbx, rcx",
    0x50a36de: "sub rax, r15", 0x50a36e1: "cmp rbx, rax",
    0x50a36e9: "mov rdi, qword ptr [rdi + 8]",
    0x537d7db: "mov word ptr [rsp + 8], 0x100",
    0x5077253: "mov byte ptr [rdi + 1], 2",
    0x5073b58: "mov byte ptr [rcx + rax], 0x2c",
    0x5073bf3: "mov rdx, rbx", 0x4e1c25d: "xor r8d, r8d",
    0x2eabc67: "mov rax, rdi", 0x2eabc6a: "mov rdx, r9",
    0x4e1c288: "mov rsi, rax", 0x50a351e: "mov rbx, rdx",
    0x50a352f: "mov r15d, 1", 0x50a3535: "mov rbp, rsi",
    0x50a3540: "lea rax, [rbx + r15]", 0x50a3544: "cmp rax, 1",
    0x50a354e: "movzx r14d, byte ptr [rbp]",
    0x50a3553: "movzx r13d, byte ptr [r12 + r14]",
    0x50a3558: "inc rbp", 0x50a355b: "dec r15", 0x50a355e: "test r13b, r13b",
    0x50a36ed: "add rdi, r15", 0x50a36f0: "mov rdx, rbx",
    0x50a36f9: "add r15, rbx", 0x50a36fc: "mov qword ptr [r14 + 0x10], r15",
}.items():
    i = ins[va]
    assert i.mnemonic + " " + i.op_str == expected, (hex(va), i.op_str)


def imm(va):
    op = ins[va].operands[-1]
    assert op.type == cs.CS_OP_IMM
    return op.imm


height = read(ro, target(0x537d7eb), imm(0x537d7f7))
key = read(ro, target(0x537d80d), imm(0x537d819))
prefix = imm(0x2eabb62).to_bytes(2, "little")
alphabet = read(ro, target(0x2eabb89), 16)
assert (height, key, prefix, alphabet) == (b"height", b"d", b"0x", b"0123456789abcdef")
size, count = imm(0x5073be9), imm(0x5073bee)
assert size == 2 + count * 2 == 66
table = read(ro, slots[target(0x50a3521)], 256)
domain = sorted(set(height + key + prefix + alphabet))


def check_table(data):
    for byte in domain:
        if data[byte]:
            raise ValueError(f"escape[{byte:#x}]={data[byte]}")


check_table(table)
print(f"946dcc escape sha256={sha256(table).hexdigest()} zero[{len(domain)}]={bytes(domain)!r}")
for byte in (ord("x"), ord("h"), ord("f")):
    damaged = bytearray(table)
    damaged[byte] = table[34]
    try:
        check_table(damaged)
    except ValueError as error:
        print("rejected", error)
    else:
        raise AssertionError("corruption accepted")

capacity = imm(0x50e7008)
assert capacity == imm(0x50e6ff4) == 128 and imm(0x50e7015) == 0
punct = bytes(map(imm, [0x537d7d0, 0x507726b, 0x507728f, 0x50772b1,
                         0x5073b58, 0x5073b7b, 0x5073b9f, 0x5073bbe,
                         0x4e1c27a, 0x4e1c29d, 0x537d850, 0x50e70db]))
left = punct[:2] + height + punct[2:4]
middle = punct[4:6] + key + punct[6:9] + prefix
right = punct[9:]
fixed = len(left + middle + right) + 2 * count
assert fixed + 20 <= capacity
print("line fragments", left, middle, right, f"bytes={fixed+1}..{fixed+20} capacity={capacity}")
heights = [0, 2**64 - 1] + [10**k + d for k in range(20) for d in (-1, 0, 1)]
rows = bytearray()
for i in range(256):
    raw = [(i + 17*j) % 256 for j in range(count)]
    digits = bytes(alphabet[n] for b in raw for n in (b >> 4, b & 15))
    rows.extend(left + str(heights[i % len(heights)]).encode() + middle + digits + right)
assert Path(sys.argv[1]).read_bytes() == rows
print("child 256 rows matched", len(rows), "bytes", sha256(rows).hexdigest())
