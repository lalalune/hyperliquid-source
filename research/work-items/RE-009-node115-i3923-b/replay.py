"""Static result-flow slices only. No target code is loaded for execution."""
import hashlib
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

P = Path(__file__).parent
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert __debug__ and hashlib.sha256(TARGET.read_bytes()).hexdigest() == SHA
if not __debug__:
    raise RuntimeError("assertions required")
print(SHA)
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
code = {}
rel = {}
with TARGET.open("rb") as stream:
    elf = ELFFile(stream)
    sec = elf.get_section_by_name(".text")
    for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        start, end, size, section, *_ = line.split()
        a, b = int(start, 16), int(end, 16)
        if a not in (0x38c40f0, 0x4d98c40, 0x37c0160):
            continue
        assert section == ".text" and b - a == int(size)
        stream.seek(a - sec["sh_addr"] + sec["sh_offset"])
        data = stream.read(b-a)
        print(start, end, hashlib.sha256(data).hexdigest())
        for ins in decoder.disasm(data, a):
            code[ins.address] = ins
        assert ins.address + ins.size == b
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 8:
            rel[r["r_offset"]] = r["r_addend"]


def destination(i):
    op = i.operands[0]
    if op.type == X86_OP_IMM:
        return op.imm
    assert op.mem.base == X86_REG_RIP
    return rel[i.address + i.size + op.mem.disp]


edges = {
    0x4d98cab: 0x38c40f0, 0x38c4205: 0x15021d0, 0x38c42bb: 0x4468e30,
    0x38c4361: 0x3d71420, 0x38c44b5: 0x1500d20, 0x38c4819: 0x37c0160,
    0x38c4985: 0x3d71a60, 0x38c49be: 0x15b0450, 0x38c49d6: 0x14cca10,
    0x38c4a1a: 0x1535fd0, 0x38c4d8d: 0x4468b70, 0x4d98e7d: 0x38c56f0,
}
for pc, target in edges.items():
    i = code[pc]
    assert i.mnemonic == "call" and destination(i) == target
    print(hex(pc), i.bytes.hex(), "->", hex(target))

for pc in (0x37c01b4, 0x37c01b8, 0x37c01bd, 0x37c0308, 0x38c4823,
           0x38c4830, 0x38c4968, 0x38c4970, 0x38c4a5f, 0x38c4db8,
           0x38c4dbc, 0x38c4dc4, 0x4d98cb8, 0x4d98e40, 0x4d98e6b):
    i = code[pc]
    print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)

MASK = (1 << 64) - 1
ERR = 1 << 63
A, C, NAMES, SELECT = 0x10000, 0x20000, 0x30000, 0x40000


class Slice:
    """Evaluate integer and move instructions on the selected straight/branch paths."""
    def __init__(self):
        self.reg = {"rsp": C}
        self.mem = {}
        self.frees = []
        self.phase = 1

    def address(self, o):
        m = o.mem
        def base(n):
            if n == X86_REG_RIP:
                return self.i.address + self.i.size
            return self.reg[self.i.reg_name(n)] if n else 0
        return base(m.base) + base(m.index) * m.scale + m.disp

    def read(self, o):
        if o.type == X86_OP_IMM:
            return o.imm & MASK
        if o.type == X86_OP_REG:
            return self.reg[self.i.reg_name(o.reg)]
        assert o.type == X86_OP_MEM
        addr = self.address(o)
        if o.size == 16:
            return self.mem[addr], self.mem[addr+8]
        if addr in rel:
            return rel[addr]
        return self.mem[addr] & ((1 << (8*o.size))-1)

    def write(self, o, value):
        if o.type == X86_OP_REG:
            name = self.i.reg_name(o.reg)
            self.reg[{"eax": "rax", "edx": "rdx", "ebx": "rbx"}.get(name, name)] = value
        elif o.size == 16:
            addr = self.address(o)
            self.mem[addr], self.mem[addr+8] = value
        else:
            self.mem[self.address(o)] = value

    def run(self, pc, *stops):
        z = overflow = None
        for _ in range(300):
            if pc in stops:
                return pc
            self.i = i = code[pc]
            pc += i.size
            m, ops = i.mnemonic, i.operands
            d = ops[0]
            if m in ("mov", "movabs", "movaps", "movups"):
                self.write(d, self.read(ops[1]))
            elif m == "lea":
                self.write(d, self.address(ops[1]))
            elif m == "xor":
                assert d.reg == ops[1].reg
                self.write(d, 0)
            elif m in ("test", "cmp"):
                x, y = map(self.read, ops)
                z = (x == y) if m == "cmp" else (x & y == 0)
                overflow = bool((x ^ y) & (x ^ (x-y)) & ERR)
            elif m == "neg":
                x = self.read(d)
                overflow = x == ERR
                self.write(d, -x & MASK)
            elif m in ("add", "dec", "shl"):
                x = self.read(d)
                if m == "dec":
                    x -= 1
                elif m == "add":
                    x += self.read(ops[1])
                else:
                    x <<= self.read(ops[1])
                self.write(d, x & MASK)
                z = (x & MASK) == 0
            elif m in ("je", "jne", "jno", "jmp"):
                take = {"je": z, "jne": not z, "jno": not overflow, "jmp": True}[m]
                if take:
                    pc = self.read(d)
            elif m == "call":
                assert self.read(d) == 0x635de30
                ptr, size = self.reg["rdi"], self.reg["rsi"]
                if ptr != SELECT:
                    self.frees.append((self.phase, ptr, size))
                else:
                    assert size == 56
            else:
                raise ValueError(hex(i.address), m)
        raise ValueError("slice did not terminate")


def compare(mode):
    s = Slice()
    r, mem, run = s.reg, s.mem, s.run
    run(0x4d98ca1, 0x4d98ca6)
    out = r["rdi"]
    r["rsp"] = A
    run(0x38c4109, code[0x38c4109].size + 0x38c4109)
    sizes = [len(str(h)) for h in (0, 10, 2**64-1, 999)]
    n = 0 if mode == "empty" else len(sizes)
    mem[A+0x58], mem[A+0x60] = int(mode == "directory"), 1
    if run(0x38c420b, 0x38c4232, 0x38c4c78) == 0x38c4232:
        mem[A], mem[A+8] = (ERR if mode == "scan" else 4), 2
        if run(0x38c42c0, 0x38c42ec, 0x38c4bbd) == 0x38c42ec:
            mem[A+0x138], mem[A+0x140], mem[A+0x148] = 7, SELECT, n
            if run(0x38c436e, 0x38c4622, 0x38c437f) == 0x38c4622:
                run(0x38c4734, 0x38c4b43)
            else:
                r["al"] = int(mode == "exists")
                if run(0x38c44bb, 0x38c44c3, 0x38c4755) == 0x38c44c3:
                    run(0x38c4601, 0x38c4b09)
                else:
                    run(0x38c478a, 0x38c479e)
                    assert r["rsi"] == 24*n
                    r.update(rax=NAMES, r14=SELECT)
                    run(0x38c47d9, 0x38c4819)
                    assert r["rsi"] - r["rdi"] == n*8
                    # Supply projected rows at the actual collector destination.
                    dest = mem[r["rdx"]+16]
                    for j, size in enumerate(sizes):
                        row = dest + 24*j
                        mem[row], mem[row+8], mem[row+16] = size, 0x50000+32*j, size
                    mem[mem[r["rdx"]]] = n
                    run(0x38c481e, 0x38c4838)
                    run(0x38c488b, 0x38c48a3)
                    run(0x38c4968, 0x38c4978)
                    assert (mem[A+0x288], mem[A+0x290]) == (dest, dest+24*n)
                    run(0x38c498a, 0x38c4992)
                    mem[A] = ERR if mode == "quote" else 8
                    boundary = run(0x38c49c3, 0x38c49d6, 0x38c49e0)
                    if boundary == 0x38c49d6:
                        r["rax"] = 3
                        run(0x38c49db, 0x38c4a44)
                    else:
                        r["rax"] = 4 if mode == "runner" else 0
                        run(0x38c4a20, 0x38c4a23)
                        boundary = run(0x38c4a3b, 0x38c4cac, 0x38c4a44)
                    if boundary == 0x38c4cac:
                        # Normal post-marker exit. Selection has spare capacity.
                        run(0x38c4d68, 0x38c4d70)
                        run(0x38c4d94, 0x38c4dc7)
                    else:
                        run(0x38c4a44, 0x38c4a62)
                        run(0x38c4a9d, 0x38c4aec)
    s.phase = 2
    r["rsp"] = C
    if run(0x4d98cb1, 0x4d98cbe, 0x4d98df6) == 0x4d98cbe:
        run(0x4d98cbe, 0x4d98cc3)
        error, cap, length = r["rax"], 0, 0
    else:
        run(0x4d98df6, 0x4d98e09)
        error, cap, length = 0, mem[C], mem[C+16]
        assert mem[C+8] == (NAMES if length else 8), "wrong returned allocation"
        run(0x4d98e17, 0x4d98e7a)
    if s.frees:
        assert [ptr for _, ptr, _ in s.frees] == [0x50000+32*j for j in range(n)] + [NAMES], "wrong drop sequence"
    return " ".join([mode, str(error), str(cap), str(length)] +
                    [f"{phase}:{size}" for phase, _, size in s.frees])


with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = Path(tmp)/"archive"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-O", "--target",
                    "x86_64-unknown-linux-gnu", str(P/"archive.rs"), "-o", str(exe)], check=True)
    actual = subprocess.check_output([str(exe)], text=True).splitlines()
expected = [compare(m) for m in "directory scan exists empty quote runner done".split()]
for a, b in zip(expected, actual, strict=True):
    print("#115", a, "| Rust", b)
    assert a == b

for pc, before, after in [(0x38c4dbc, 0xb0, 0x138), (0x4d98e40, 24, 16)]:
    original = code[pc]
    raw = bytearray(original.bytes)
    if pc == 0x38c4dbc:
        assert raw[-4:] == before.to_bytes(4, "little")
        raw[-4:] = after.to_bytes(4, "little")
    else:
        assert raw[-1] == before
        raw[-1] = after
    code[pc] = next(decoder.disasm(bytes(raw), pc))
    try:
        compare("done")
    except AssertionError as exc:
        print("rejected", hex(pc), code[pc].op_str, str(exc))
    else:
        raise ValueError("undetected corruption")
    code[pc] = original
