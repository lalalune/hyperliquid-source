"""Static #115 CLI handoff comparison. Run at repository root."""
import csv
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not (__debug__):
    raise AssertionError()
packet = Path(__file__).resolve().parent
raw = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(raw).hexdigest()
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("node115", digest)
elf = ELFFile(io.BytesIO(raw))


def read(va, size):
    pos, = elf.address_offsets(va, size)
    return raw[pos:pos+size]


md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {}
roots = {0x2cd8370, 0x2ae1690, 0x2ae41e0, 0x564cce0, 0x5654bf0,
         0x564d700, 0x163a4b0, 0x165de90, 0x165dfb0, 0x1630c90,
         0x2ab8cc0, 0x1680c10, 0x1680e80, 0x5c9b030}
with open("work/index/node-115-fde.tsv") as stream:
    for row in csv.DictReader(stream, delimiter="\t"):
        start = int(row["start_va"], 16)
        if start not in roots:
            continue
        roots.remove(start)
        fde = int(row["fde_va"], 16)
        back, delta, n = struct.unpack("<Iii", read(fde+4, 12))
        cie = fde+4-back
        # Both pinned CIEs specify DW_EH_PE_pcrel | DW_EH_PE_sdata4.
        if not (read(cie+8, 9).hex() == "017a5200017810011b" or (
            read(cie+8, 17).hex() == "017a504c5200017810079b11244b051b1b")):
            raise AssertionError()
        if not (fde+8+delta == start and start+n == int(row["end_va"], 16)):
            raise AssertionError()
        print(f"FDE {fde:x} [{start:x},{start+n:x})")
        if start in (0x2cd8370, 0x2ae1690, 0x2ae41e0, 0x564cce0, 0x165de90, 0x165dfb0):
            for i in md.disasm(read(start, n), start):
                ins[i.address] = i
            if not (i.address+i.size == start+n):
                raise AssertionError()
if not (not roots):
    raise AssertionError()
rela = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
        if r["r_info_type"] == 8}


def check(a, op, args=None):
    i = ins[a]
    if not (i.mnemonic == op and (args is None or i.op_str == args)):
        raise AssertionError((hex(a), i.op_str))
    print(f"{a:x} {i.bytes.hex()} {op} {i.op_str}".rstrip())
    return i


def call(a, target):
    i = ins[a]
    if not (i.mnemonic == "call"):
        raise AssertionError()
    x, = i.operands
    if x.type == X86_OP_IMM:
        dest, via = x.imm, "direct"
    else:
        if not (x.type == X86_OP_MEM and x.mem.base == X86_REG_RIP):
            raise AssertionError()
        slot = a+i.size+x.mem.disp
        dest, via = rela[slot], hex(slot)
    if not (dest == target):
        raise AssertionError()
    print(f"{a:x} {i.bytes.hex()} call {via} -> {dest:x}")


for a, t in [(0x2cd83a2, 0x2ae1690), (0x2ae1a47, 0x2ae41e0),
             (0x2ae42dc, 0x163a4b0), (0x2ae42f5, 0x564d700),
             (0x2ae430b, 0x165de90), (0x165decc, 0x165dfb0),
             (0x165e26b, 0x1630c90), (0x2ae437a, 0x564cce0),
             (0x564ce57, 0x5654bf0), (0x564cef7, 0x1680c10),
             (0x2ae4385, 0x2ab8cc0), (0x2ae61b3, 0x5c9b030),
             (0x2ae62f9, 0x1680e80)]:
    call(a, t)
if not (0x6040e4 + struct.unpack("<i", read(0x6040e4, 4))[0] == 0x2ae420b):
    raise AssertionError()
for a, op, args in [
    (0x2ae4233, "movabs", "rbp, 0x8000000000000000"),
    (0x2ae42fb, "lea", "rdi, [rsp + 0x50]"),
    (0x2ae4300, "lea", "r15, [rsp + 0x380]"),
    (0x2ae4308, "mov", "rsi, r15"),
    (0x2ae611b, "mov", "qword ptr [rsp + 0x10], r15"),
    (0x2ae623d, "mov", "qword ptr [rsp + 0x10], r15"),
    (0x165dea1, "mov", "rbx, rdi"), (0x165dec9, "mov", "rdi, rbx"),
    (0x165dfc7, "mov", "rbx, rdi"),
    (0x165e023, "movabs", "rbp, 0x8000000000000000"),
    (0x165e24d, "lea", "r15, [rbp + 1]"),
    (0x165e256, "lea", "rdi, [rsp + 0x20]"),
    (0x165e270, "cmp", "qword ptr [rsp + 0x20], rbp"),
    (0x165e275, "jne", "0x165e2ca"),
    (0x2ae4311, "lea", "r14, [rbp + 1]"),
    (0x2ae4315, "cmp", "qword ptr [rsp + 0x50], r14"),
    (0x2ae431a, "je", "0x2ae601b"),
    (0x2ae4367, "lea", "rdi, [rsp + 0xd0]"),
    (0x2ae436f, "lea", "r13, [rsp + 0x380]"),
    (0x2ae4377, "mov", "rsi, r13"),
    (0x564ccf4, "mov", "rbx, rdi"), (0x564ce4d, "lea", "rdi, [rsp + 0x20]"),
    (0x564ce62, "je", "0x564cef0"), (0x564cefd, "ud2", ""),
    (0x2ae4436, "je", "0x2ae6052"), (0x2ae6096, "jae", "0x2ae61be"),
    (0x2ae61b1, "xor", "edi, edi"), (0x2ae62d3, "mov", "qword ptr [rsp + 0xd0], r15"),
    (0x2ae62f1, "lea", "rsi, [rsp + 0xd0]")]:
    check(a, op, args)
inner = check(0x564ce5d, "cmp", "dword ptr [rsp + 0x20], 0x10")
outer = check(0x2ae4432, "cmp", "rcx, 0x10")
add = check(0x2ae6092, "add", "al, 0xf1").operands[1].imm
limit = check(0x2ae6094, "cmp", "al, 2").operands[1].imm


def moves(start, end, stack, regs=None):
    """Propagate individual bytes over gapless straight-line copy instructions."""
    regs = {} if regs is None else regs
    out = bytearray(200)
    bases = {"rsp": stack, "rbx": out}
    a = start
    while a < end:
        i = ins[a]
        if not (i.mnemonic in ("mov", "movups", "movaps")):
            raise AssertionError()
        dst, src = i.operands
        if not (dst.size == src.size):
            raise AssertionError()
        if src.type == X86_OP_MEM:
            if not (not src.mem.index and dst.type == X86_OP_REG):
                raise AssertionError()
            buf = bases[i.reg_name(src.mem.base)]
            regs[i.reg_name(dst.reg)] = buf[src.mem.disp:src.mem.disp+src.size]
        else:
            if not (src.type == X86_OP_REG and dst.type == X86_OP_MEM and not dst.mem.index):
                raise AssertionError()
            buf = bases[i.reg_name(dst.mem.base)]
            data = regs[i.reg_name(src.reg)]
            if not (len(data) == dst.size):
                raise AssertionError()
            buf[dst.mem.disp:dst.mem.disp+dst.size] = data
        a += i.size
    if not (a == end):
        raise AssertionError()
    return out, regs


def frame(offset, data):
    buf = bytearray(0x700)
    buf[offset:offset+len(data)] = data
    return buf


def equal(i, data):
    return int.from_bytes(data[:i.operands[0].size], "little") == i.operands[1].imm


def reference(parsed, command):
    stack = frame(0x50, parsed)
    if int.from_bytes(parsed[:8], "little") == sentinel:
        _, regs = moves(0x2ae601b, 0x2ae6092, stack)
        al = regs["rax"][0]
        action = "report" if (al + add) % 256 >= limit else "zero"
        return [action + " " + stack[0x380:0x3b8].hex()]
    moves(0x2ae4320, 0x2ae4367, stack)
    log = ["config " + stack[0x380:0x3d0].hex()]
    if equal(inner, command):
        return log + ["missing"]
    config, _ = moves(0x564ce68, 0x564ceb5, frame(0x20, command))
    stack[0xd0:0x148] = config[:120]
    _, regs = moves(0x2ae438a, 0x2ae4432, stack)
    if not (not equal(outer, regs["rcx"])):
        raise AssertionError()
    parent, _ = moves(0x2ae4443, 0x2ae44c8, stack, regs)
    return log + ["install " + parent[0x10:0x88].hex()]


sentinel = ins[0x165e023].operands[1].imm + ins[0x165e24d].operands[1].mem.disp
if not (sentinel == ins[0x2ae4233].operands[1].imm + ins[0x2ae4311].operands[1].mem.disp):
    raise AssertionError()
sentinel %= 1 << 64
word = sentinel.to_bytes(8, "little")
print("worker error marker", word.hex(), "little endian")
cases, expected = [], []
for kind in range(256):
    source = bytearray(range(1, 57))
    source[48] = kind
    parsed, _ = moves(0x165e2ca, 0x165e2f1, frame(0x20, source), {"r15": word})
    parsed[64:80] = b"\xda"*16
    cases.append(parsed[:80].hex())
    expected.extend(reference(parsed[:80], None))
for head in [sentinel-1, sentinel+1, 1, 0, 2**64-1]:
    parsed, _ = moves(0x165e3db, 0x165e416, frame(0xa8, head.to_bytes(8, "little")+bytes(range(8, 80))))
    for tag in [2, 3, 15, 16, 17, 2**32+16, 2**32+2]:
        command = tag.to_bytes(8, "little")+bytes(range(8, 120))
        cases.append(parsed[:80].hex()+command.hex())
        expected.extend(reference(parsed[:80], command))

with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = Path(tmp)/"handoff"

    def compare(src):
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-o", exe, src], check=True)
        got = subprocess.run([exe], input="\n".join(cases)+"\n", text=True, check=True,
                             stdout=subprocess.PIPE).stdout.splitlines()
        return got

    source = packet/"handoff.rs"
    actual = compare(source)
    if not (actual == expected):
        raise AssertionError()
    for k in [12, 15, 16, 17, 256, 257, 262, 263]:
        print(k, actual[k])
    print(len(cases), "cases", len(actual), "matching records", hashlib.sha256(
        "\n".join(actual).encode()).hexdigest())
    for old, new in [("payload[48]", "payload[49]"), ("8..64", "9..65"),
                     ("as u32", "as u64"), ("== (1 << 63) + 1", "& 0xff == 1"),
                     ("select(*parsed)", "select({let mut p=*parsed; p.swap(78,79); p})")]:
        mutant = Path(tmp)/"mutant.rs"
        if not (source.read_text().count(old) == 1):
            raise AssertionError()
        mutant.write_text(source.read_text().replace(old, new))
        changed = compare(mutant)
        if not (changed != expected):
            raise AssertionError()
        print("rejected", old, "->", new, "first differing record",
              next(i for i, pair in enumerate(zip(changed, expected)) if pair[0] != pair[1]))
