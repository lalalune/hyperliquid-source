"""Static wide caller slices and differential checks of independently built Rust."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.descriptions import describe_reloc_type

sys.path.insert(0, "tools")
import fde_extents

packet = Path(__file__).resolve().parent
src = Path("src/node115-mid-market-plan")
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = ELFFile(BytesIO(data))
frames = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)


def read(a, n):
    pos = next(elf.address_offsets(a, n))
    return data[pos:pos+n]


def body(a):
    f = frames[a]
    raw = read(a, f["end"]-a)
    print("FDE", hex(f["fde"]), hex(a), hex(f["end"]), sha256(raw).hexdigest())
    return raw


def decode(a, raw):
    ins = {i.address-a: i for i in md.disasm(raw, a)}
    assert sum(i.size for i in ins.values()) == len(raw)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm-a in ins
    return ins


def inspect(a, raw, builder, mode, corrupt=False):
    d = decode(a, raw)

    def check(off, op):
        i = d[off]
        assert i.mnemonic + " " + i.op_str == op, (hex(i.address), i.mnemonic, i.op_str, op)

    def edge(off, op, dest):
        check(off, f"{op} {a+dest:#x}")

    check(0x11, "mov r14, r8")
    edge(0x33, "jne", 0x29f)
    check(0x229, "lea rdx, [rdi + rdi*2]")
    check(0x22d, "shl rdx, 5")
    check(0x231, "mov rax, r14")
    check(0x234, "neg rax")
    check(0x237, "cmovs rax, r14")
    check(0x23b, "mul qword ptr [rcx + rdx + 0x20]")
    check(0x240, "movabs rcx, 0x8000000000000000")
    check(0x24a, "movabs r15, 0x7fffffffffffffff")
    edge(0x254, "jo", 0x5f6)
    check(0x25a, "add rcx, -2")
    check(0x25e, "cmp rax, rcx")
    edge(0x261, "ja", 0x5f6)
    check(0x26c, f"cmp byte ptr [r13 + {mode:#x}], 2")
    low, high = (d[o].operands[1].imm for o in (0x274, 0x27e))
    check(0x274, f"movabs rcx, {low:#x}")
    check(0x27e, f"movabs rdx, {high:#x}")
    check(0x288, "cmove rdx, rcx")
    check(0x28c, "cmp rax, rdx")
    edge(0x28f, "jae", 0x51c)
    check(0x546, "call 0x51d3200")
    check(0x54e, "cvtsi2sd xmm0, r14")
    constants = []
    for off in (0x553, 0x585, 0x593, 0x5b8):
        i = d[off]
        addr = i.address + i.size + i.disp
        literal = read(addr, 8)
        if corrupt and off == 0x553:
            literal = literal[:-1] + bytes([literal[-1] ^ 0x80])
        constants.append(struct.unpack("<d", literal)[0])
        if off == 0x553 and constants[0] != 0.2:
            raise ValueError(f"wrong factor at {addr:#x}: {constants[0]}")
        print(hex(addr), read(addr, 8).hex(), constants[-1])
    assert constants[1:] == [-2**63, 2**63, 2**63-1024]
    assert d[0x553].mnemonic == "mulsd"
    check(0x59d, "movapd xmm1, xmm0")
    edge(0x5a1, "jmp", 0x5b3)
    check(0x5b3, "cvttsd2si rax, xmm1")
    check(0x5cb, "cmovnp r14, rax")
    edge(0x5d9, "je", 0x2ab)
    edge(0x5df, "jmp", 0x2f1)
    edge(0x2a9, "jne", 0x2f1)
    edge(0x2d1, "jmp", 0x307)
    check(0x321, "mov r15, r14")
    check(0x34e, "call 0x42320d0")
    check(0x37c, "xor ecx, ecx")
    check(0x37e, "test r15, r15")
    check(0x381, "setns cl")
    check(0x3ab, "mov r8, r15")
    check(0x3ae, "neg r8")
    check(0x3b1, "cmovs r8, r15")
    check(0x3ce, f"call {builder:#x}")
    for off, i in d.items():
        if (0x229 <= off <= 0x28f or 0x54e <= off <= 0x5df or
                off in (0x11, 0x33, 0x2a9, 0x2d1, 0x321, 0x34e, 0x37c, 0x37e,
                        0x381, 0x3ab, 0x3ae, 0x3b1, 0x3ce, 0x546, 0x5f6, 0x5fd)):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    callee = decode(builder, body(builder))
    insert = 0x5901dd0 if builder == 0x58f5450 else 0x5909b30
    for off, op in [
        (0x11, "mov qword ptr [rsp + 0x28], r8"),
        (0x16, "mov dword ptr [rsp + 0x14], ecx"),
        (0x2fe, "mov rdx, qword ptr [rsp + 0x28]"),
        (0x303, "mov qword ptr [rsp + 0x38], rdx"),
        (0x333, "mov ecx, dword ptr [rsp + 0x14]"),
        (0x337, "mov byte ptr [rsp + 0xe2], cl"),
        (0x382, f"call {insert:#x}"),
    ]:
        assert callee[off].mnemonic + " " + callee[off].op_str == op
        i = callee[off]
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    return low, high, constants[0]


def oracle(q, word, mode, on, low, high, factor):
    # Unsigned MUL high half, JA and JAE, then the in-range SSE path.
    upper, lower = divmod(abs(q)*word, 2**64)
    if on and (upper or lower > 2**63-2):
        return "trap"
    scale = on and lower >= (low if mode == 2 else high)
    x = int(float(q)*factor) if scale else q
    return f"{int(x >= 0)} {abs(x)} {int(scale)}"


def excerpt(path, name):
    obj = ELFFile(BytesIO(path.read_bytes()))
    sym = obj.get_section_by_name(".symtab")
    section, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and name in s.name]
    print(section.name, section.data().hex())
    rel = obj.get_section_by_name(".rela" + section.name)
    for r in rel.iter_relocations():
        target = sym.get_symbol(r["r_info_sym"])
        sec = obj.get_section(target["st_shndx"])
        pos = target["st_value"]
        print(hex(r["r_offset"]), describe_reloc_type(r["r_info_type"], obj),
              target.name, r["r_addend"], sec.name, hex(pos), target["st_size"],
              sec.data()[pos:pos+8].hex())


def run(args, **kw):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE, **kw).stdout


def test(params, out):
    rust = ["rustc", "+1.95.0"]
    print(run(rust + ["-V"]).strip())
    flags = rust + ["--edition", "2021", "-O", "--emit=obj,link", "--out-dir", out]
    run(flags + [src/"lib.rs", "--crate-name", "node115_mid_market_plan", "--crate-type", "rlib"])
    run(flags + [packet/"probe.rs", "--extern",
                 f"node115_mid_market_plan={out}/libnode115_mid_market_plan.rlib"])
    excerpt(out/"node115_mid_market_plan.o", "WideOrder4plan")
    excerpt(out/"probe.o", ".text.project")
    cases = set()
    for mode in (0, 1, 2, 3, 255):
        for q in (-2**63, -2**63+2, -2**53-3, -5, -4, -1, 0, 1, 4, 5,
                  2**53+3, 2**63-2, 2**63-1):
            cases.add((q, 2**64-1, mode, 0))
            for w in (0, 1, 2, 2**64-1):
                cases.add((q, w, mode, 1))
            for bound in (10**10, 10**11, 2**63-1, 2**64):
                for delta in (-1, 0, 1):
                    w = bound//max(abs(q), 1)+delta
                    if 0 <= w < 2**64:
                        cases.add((q, w, mode, 1))
    cases = sorted(cases)
    stdin = "".join("%d %d %d %d\n" % row for row in cases)
    actual = run([out/"probe"], input=stdin)
    expected = [oracle(*row, *params) for row in cases]
    assert actual.splitlines() == expected
    print("cases", len(cases), "trap", expected.count("trap"), "scaled",
          sum(s.endswith(" 1") for s in expected), "output", sha256(actual.encode()).hexdigest())
    for row in [(-4, 2500000000, 2, 1), (-4, 2500000000, 3, 1),
                (2**63-2, 1, 0, 1), (2**63-1, 1, 0, 1), (-2**63, 2, 2, 1)]:
        print(row, actual.splitlines()[cases.index(row)])


a, b = 0x54dc210, 0x54db9a0
x, y = body(a), body(b)
assert len(x) == len(y) == 2152
print("peer raw differences", sum(p != q for p, q in zip(x, y)), "of", len(x))
for helper in (0x51d3200, 0x42320d0, 0x5901dd0, 0x5909b30):
    body(helper)
try:
    inspect(a, x, 0x58f5450, 0xb9a, corrupt=True)
except ValueError as e:
    assert str(e) == "wrong factor at 0x4592d8: -0.2"
    print("rejected corrupt literal", e)
else:
    raise AssertionError("corrupt literal accepted")
params = inspect(a, x, 0x58f5450, 0xb9a)
assert params == inspect(b, y, 0x58f5840, 0x170a)
with tempfile.TemporaryDirectory(dir="work") as td:
    test(params, Path(td))
