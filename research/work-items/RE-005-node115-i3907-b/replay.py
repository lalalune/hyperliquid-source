"""Static slices only. The sole executable built here is the independent Rust probe."""
import csv
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile

assert __debug__, "run without -O"
HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
F = open("artifacts/node/115/hl-node", "rb")
assert hashlib.file_digest(F, "sha256").hexdigest() == SHA
print("RE-005 #3907 Linux x86-64 #115", SHA)
elf = ELFFile(F)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ends = {0x582b520: 0x582bce8, 0x5ad0aa0: 0x5ad0d84, 0x4dc0330: 0x4dc0459,
        0x4de6040: 0x4de6205, 0x5166d60: 0x5166ef2, 0x4cc7770: 0x4cc8447,
        0x5b29190: 0x5b2923b, 0x51dda90: 0x51dde3a}


def read(section, va, size):
    s = elf.get_section_by_name(section)
    offset = va - s["sh_addr"]
    assert 0 <= offset <= s["sh_size"] - size
    F.seek(s["sh_offset"] + offset)
    return F.read(size)


code = {}
for row in csv.DictReader(open("work/index/node-115-fde.tsv"), delimiter="\t"):
    start = int(row["start_va"], 16)
    if start not in ends:
        continue
    frame = int(row["fde_va"], 16)
    delta, length = struct.unpack("<iI", read(".eh_frame", frame+8, 8))
    assert frame+8+delta == start and start+length == ends[start] == int(row["end_va"], 16)
    code[start] = read(".text", start, length)
    if start == 0x5ad0aa0:
        aug = read(".eh_frame", frame+16, 5)
        assert aug[0] == 4
        lsda = frame+17+struct.unpack_from("<i", aug, 1)[0]
        assert lsda == int(row["lsda_va"], 16) == 0x3ef2dc
assert code.keys() == ends.keys()
table = read(".gcc_except_table", lsda, 33)
assert table[:5] == bytes.fromhex("ff9b21011c")
# ULEB call-site records, not action/type data.
it = iter(table[5:])


def uleb():
    value = 0
    for shift in range(0, 64, 7):
        b = next(it)
        value |= (b & 127) << shift
        if b < 128:
            return value
    raise ValueError


sites = [tuple(uleb() for _ in range(4)) for _ in range(5)]
assert not list(it)
assert [s for s in sites if s[0] <= 0xf1 < sum(s[:2])] == [(233, 13, 715, 0)]
print("LSDA", hex(lsda), table.hex(), "protected +233..246 -> +715 cleanup")

# The unwind and inline slices have distinct stack origins. Propagate only
# initialized qwords on the non-null tree arm, never the inactive padding.
def arguments(ins, unwind):
    regs = {"rsp": 0, "rdi": 4096}
    words = {4096+i*8: name for i, name in enumerate(("tag", "root", "height", "len"))}
    if unwind:
        sections = [(0x5b291a2, 0x5b291de), (0x5b291fa, 0x5b29226)]
    else:
        words = {k-4096: v for k, v in words.items()}
        sections = [(0x5ad0b76, 0x5ad0b89), (0x5ad0d01, 0x5ad0d2c),
                    (0x5ad0d33, 0x5ad0d56)]
    for pc, stop in sections:
        while pc < stop:
            i = ins[pc]
            pc += i.size
            if i.mnemonic in ("test", "je", "nop"):
                continue
            assert i.mnemonic in ("lea", "mov")
            dst, src = i.operands

            def addr(op):
                assert not op.mem.index
                return regs[i.reg_name(op.mem.base)] + op.mem.disp

            if src.type == X86_OP_REG:
                v = regs[i.reg_name(src.reg)]
            elif src.type == X86_OP_IMM:
                v = src.imm
            else:
                v = addr(src) if i.mnemonic == "lea" else words[addr(src)]
            if dst.type == X86_OP_MEM:
                assert dst.size == 8
                words[addr(dst)] = v
            else:
                regs[i.reg_name(dst.reg).replace("eax", "rax").replace("ecx", "rcx")] = v
        assert pc == stop
    base = regs["rsi"]
    assert (base, regs["rdi"]) == ((8, 80) if unwind else (40, 160))
    return [words.get(base+i*8) for i in range(9)]


def inspect(patch=None):
    ins = {}
    for start, data in code.items():
        if patch and start <= patch[0] < ends[start]:
            data = bytearray(data)
            data[patch[0]-start] ^= patch[1]
        for i in md.disasm(bytes(data), start):
            ins[i.address] = i
        assert i.address+i.size == ends[start]

    def check(pc, text):
        i = ins[pc]
        assert i.mnemonic+" "+i.op_str == text, hex(pc)

    edges = {0x582b5e6: 0x5ad0aa0, 0x5ad0b5f: 0x4dc0330, 0x4dc039c: 0x5166d60,
             0x5166e25: 0x4cc7770, 0x5ad0b91: 0x4de6040, 0x5ad0d71: 0x5b29190,
             0x5ad0d79: 0x63f0a50, 0x5ad0d56: 0x51dda90, 0x5b29226: 0x51dda90}
    for pc, target in edges.items():
        check(pc, f"call {target:#x}")
        if not patch:
            print(f"{pc:x} {ins[pc].bytes.hex()} -> {target:x}")
    for pc, op in {
        0x4dc036e: "cmp rdx, 0x40", 0x4dc0372: "jbe 0x4dc03b0",
        0x4dc0393: "lea rdi, [rbx + 8]", 0x4dc03a1: "movabs rax, 0x8000000000000000",
        0x4dc03ab: "mov qword ptr [rbx], rax",
        0x5166e16: "lea rdi, [rsp + 0x30]", 0x5166e20: "lea rdx, [rsp + 0x10]",
        0x5166e2a: "movups xmm0, xmmword ptr [rsp + 0x30]",
        0x5166e2f: "mov rax, qword ptr [rsp + 0x10]",
        0x5166e34: "movups xmmword ptr [rbx], xmm0", 0x5166e37: "mov qword ptr [rbx + 0x10], rax",
        0x5ad0b1a: "lea r15, [rsp + 0x30]", 0x5ad0b5c: "mov rdi, r15",
        0x5ad0b64: "movups xmm0, xmmword ptr [r15]", 0x5ad0b68: "movups xmm1, xmmword ptr [r15 + 0x10]",
        0x5ad0b6d: "movaps xmmword ptr [rsp + 0x10], xmm1", 0x5ad0b72: "movaps xmmword ptr [rsp], xmm0",
        0x5ad0b89: "lea rdi, [rsp + 0x28]", 0x5ad0b96: "mov eax, dword ptr [rsp + 0x28]",
        0x5ad0bb1: "cmp eax, 1", 0x5ad0bb4: "jne 0x5ad0c8a",
        0x5ad0bdc: "mov rax, rbp", 0x5ad0bdf: "neg rax", 0x5ad0be2: "jo 0x5ad0cfc",
        0x5ad0cff: "je 0x5ad0d2e", 0x5ad0d2c: "jmp 0x5ad0d33",
        0x5ad0d6b: "mov rbx, rax", 0x5ad0d6e: "mov rdi, rsp", 0x5ad0d76: "mov rdi, rbx",
        0x5b29190: "mov rax, qword ptr [rdi]", 0x5b29193: "mov rcx, rax",
        0x5b29196: "neg rcx", 0x5b29199: "jno 0x5b291e0", 0x5b291a9: "je 0x5b291f6",
        0x5b291de: "jmp 0x5b291fa",
        0x5ad0d5b: "cmp qword ptr [rsp + 0xa0], 0", 0x5ad0d64: "jne 0x5ad0d50",
        0x5b2922b: "cmp qword ptr [rsp + 0x50], 0", 0x5b29231: "jne 0x5b29220",
        0x51dda9b: "mov r13, rdi", 0x51dda9e: "mov rax, qword ptr [rsi + 0x40]",
        0x51ddaa5: "je 0x51ddb39", 0x51ddaab: "dec rax", 0x51ddaae: "mov qword ptr [rsi + 0x40], rax",
        0x51ddbcf: "mov rdi, qword ptr [rsi + 0x10]", 0x51ddbd3: "mov rcx, qword ptr [rsi + 0x18]",
        0x51ddbf0: "mov rdi, qword ptr [rdi + 0x400]", 0x51ddaf3: "add rcx, 0x408",
        0x51ddca0: "movzx r14d, word ptr [rdi + 0x3fc]", 0x51ddcbe: "cmp r14w, word ptr [r15 + 0x3fe]",
        0x51ddcc6: "jae 0x51ddc90", 0x51ddcb0: "cmove rsi, rbp", 0x51ddcb6: "call rbx",
        0x51ddd31: "mov qword ptr [r13], r15", 0x51ddd35: "mov qword ptr [r13 + 8], r12",
        0x51ddd39: "mov qword ptr [r13 + 0x10], r14", 0x51ddbbe: "mov qword ptr [r13], 0",
        0x51ddb95: "call rbx", 0x51ddba0: "jne 0x51ddb80", 0x51ddbaf: "cmove rsi, rax",
    }.items():
        check(pc, op)
    for pc in (0x51ddc80, 0x51ddb72, 0x51ddbb8):
        i = ins[pc]
        assert pc+i.size+i.operands[-1].mem.disp == 0x64df4a0
    state = arguments(ins, False)
    assert state == arguments(ins, True) == [1, 0, "root", "height"]*2+["len"], "iterator state"
    imm = lambda pc: ins[pc].operands[-1].imm
    fan = imm(0x4cc7c90)+1
    leaf, internal = imm(0x4cc7d16), imm(0x4cc7cc8)
    assert leaf == imm(0x5166da7) == imm(0x51ddc7b) == imm(0x51ddb6c) == imm(0x51ddba5)
    assert internal == leaf+8*fan == imm(0x51ddcab) == imm(0x51ddb8a) == imm(0x51ddbaa)
    if not patch:
        print("inline = unwind", state, "fanout", fan, "node sizes", leaf, internal)
    return fan, leaf, internal


fan, leaf, internal = inspect()
rela = elf.get_section_by_name(".rela.dyn")
bindings = [(info, dest) for slot, info, dest in struct.iter_unpack("<QQq", rela.data())
            if slot == 0x64df4a0]
assert bindings == [(8, 0x635de30)]
print("free slot 64df4a0 RELATIVE -> 635de30")
for pc, bit, name in [(0x5ad0d72, 1, "landing call"), (0x5b29208, 8, "count aliases back height"),
                      (0x5ad0d64, 1, "loop polarity"), (0x51ddcab+1, 8, "ascent size"),
                      (0x51ddca0+4, 2, "parent index aliases length")]:
    try:
        inspect((pc, bit))
    except AssertionError as err:
        print(f"rejected {pc:x} xor {bit:02x} {name}", str(err) or "size disagreement")
    else:
        raise AssertionError(name)


def schedule(n):
    # For saturated nodes every fan-th step exhausts a leaf. Each
    # additional factor of fan exhausts one more ancestor. At n+1
    # the empty-count arm drains the entire final spine including root.
    assert n+1 in (fan**2, fan**3, fan**4)
    for step in range(fan, n+2, fan):
        yield step, leaf
        span = fan**2
        while step % span == 0:
            yield step, internal
            span *= fan


version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
assert version.startswith("rustc 1.95.0 ")
print(version)
with tempfile.TemporaryDirectory(dir="work") as d:
    exe = Path(d)/"probe"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", HERE/"probe.rs", "-o", exe], check=True)
    lines = subprocess.check_output([exe], text=True).splitlines()
negative = False
seen = set()
for line in lines:
    k, n, mode, *events = line.split()
    n = int(n)
    actual = [tuple(map(int, e.split(":"))) for e in events]
    expected = list(schedule(n))
    if k == "24":
        negative = True
        assert n == 143 and mode == "walk" and actual != expected
        print("rejected same-stride K24", actual[0], actual[-1], "expected", expected[0], expected[-1])
        continue
    assert k == "20"
    seen.add((n, mode))
    if mode != "walk":
        expected = [(1, size) for _, size in expected]
    if mode == "unwind":
        # Keep the host unwind runtime's extra allocation visible.
        assert actual[-1] == (1, 56)
        actual.pop()
    assert expected == actual, (n, mode)
    print(n, mode, len(actual), "node frees equal, first/last raw", *events[:2], "...", *events[-5:])
assert negative and len(lines) == 10 and seen == {(n, m) for n in (143, 1727, 20735) for m in ("walk", "error", "unwind")}
