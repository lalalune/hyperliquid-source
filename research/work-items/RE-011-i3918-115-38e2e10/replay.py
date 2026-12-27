"""Static comparison for RE-011 #3918. Never link or run either object."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
from subprocess import check_output
from tempfile import TemporaryDirectory
import sys
import capstone as cs

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("checks require assertions")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(blob, va):
    print(hex(va), len(blob), sha256(blob).hexdigest())
    ins = list(md.disasm(blob, va))
    assert sum(i.size for i in ins) == len(blob)
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return ins


# Each term denotes a byte, in increasing little-endian register order.
inputs = [[f"{name}{j}" for j in range(8)] for name in "abcd"]
aliases = dict(al="rax", cl="rcx", dl="rdx", eax="rax", ecx="rcx",
               r8b="r8", r8d="r8", r9d="r9")


def trace(ins, target=False):
    regs = dict(zip(("rsi", "rdx", "rcx", "r8"), inputs))
    base = "rdi"
    if target:
        # Checked separately below, including the third word's spill.
        regs = dict(zip(("r15", "r12", "spill", "rbp"), inputs))
        base = "r14"
    out = [None] * 128
    stores = []
    for i in ins:
        op, args = i.mnemonic, i.operands
        if target and i.address == 0x38e31f6:
            assert i.op_str == "qword ptr [rax], 0x80"
            continue
        dst = args[0]
        if dst.type == cs.CS_OP_MEM:
            assert op in ("mov", "movups", "movdqu")
            assert i.reg_name(dst.mem.base) == base and not dst.mem.index
            off, n = dst.mem.disp, dst.size
            assert 0 <= off <= 128 - n
            src = args[1]
            if src.type == cs.CS_OP_IMM:
                assert src.imm == 0
                value = [0] * n
            else:
                value = regs[i.reg_name(src.reg)]
            assert len(value) == n
            stores.append((off, n))
            out[off:off+n] = value
            continue
        name = i.reg_name(dst.reg)
        key = aliases.get(name, name)
        size = 16 if name.startswith("xmm") else 8
        if op == "bswap":
            assert dst.size == 8
            value = regs[key][::-1]
        elif op == "sar":
            assert dst.size == 8 and args[1].imm == 63
            high = regs[key][-1]
            assert high in ("a7", "d7")
            value = ["sign(" + high + ")"] * 8
        elif op == "movabs":
            assert args[1].imm == 0x0101010101010101
            value = [1] * 8
        elif args[1].type == cs.CS_OP_MEM:
            assert target and i.op_str == "rdi, qword ptr [rsp + 0xe0]"
            value = regs["spill"]
        else:
            src = i.reg_name(args[1].reg)
            src_key = aliases.get(src, src)
            if op in ("pxor", "xorps"):
                assert key == src_key
                value = [0] * 16
            else:
                x = regs[src_key][:args[1].size]
                if op in ("mov", "movd", "movzx"):
                    value = x + [0] * (size - len(x))
                elif op == "imul":
                    # Either operand can hold the repeated-byte multiplier.
                    y = regs[key]
                    if x == [1] * 8:
                        x, y = y, x
                    assert y == [1] * 8 and x[1:] == [0] * 7
                    value = x[:1] * 8
                elif op == "punpcklbw":
                    value = [b for pair in zip(regs[key][:8], x[:8]) for b in pair]
                elif op in ("pshuflw", "pshufd"):
                    width = 2 if op == "pshuflw" else 4
                    value = []
                    for j in range(4):
                        k = ((args[2].imm >> (2*j)) & 3) * width
                        value.extend(x[k:k+width])
                    value.extend(x[4*width:])
                else:
                    raise ValueError(i.mnemonic)
        assert len(value) == size
        regs[key] = value
    assert None not in out
    return out, stores


def build(tmp, name):
    obj = tmp / (name + ".o")
    check_output(["rustc", "--target", "x86_64-unknown-linux-gnu", "--crate-type",
                  "lib", "--emit=obj", "-O", "result.rs", "-o", obj], cwd=HERE)
    sections = {}
    for fn in ("baseline", "encode"):
        path = tmp / fn
        check_output(["objcopy", "-O", "binary", "-j", ".text." + fn, obj, path])
        sections[fn] = path.read_bytes()
    return sections


def compare(ref, trial):
    a, b = ref
    c, d = trial
    return sum(x == y for x, y in zip(a, c)), b == d


def main():
    print("RE-011 #3918 Linux x86-64 #115", SHA)
    print("python3 -I replay.py (from packet, repository root optional argument)")
    print("Capstone", cs.__version__, check_output(["rustc", "-V"], text=True).strip())
    print(check_output(["objcopy", "--version"], text=True).splitlines()[0])
    print("result.rs", sha256((HERE / "result.rs").read_bytes()).hexdigest())
    root = Path(sys.argv[1]) if len(sys.argv) == 2 else HERE.parents[2]
    with (root / "artifacts/node/115/hl-node").open("rb") as f:
        h = sha256()
        for chunk in iter(lambda: f.read(1048576), b""):
            h.update(chunk)
        assert h.hexdigest() == SHA
        # .data.rel.ro addresses and .rela.dyn rows in the pinned node.
        for i, (selector, handler) in enumerate(((0x080f, 0x38e2e10), (0x0810, 0x38e3cf0))):
            va = 0x646e6e0 + 0x20 * i
            f.seek(va - 0x2000)
            assert int.from_bytes(f.read(20), "big") == selector
            f.seek(0x9a488 + 24 * i)
            assert unpack("<QQq", f.read(24)) == (va + 24, 8, handler)
        pos = 0xca6ed8 + 0x578a70
        f.seek(pos)
        length, cie_delta, rel, span = unpack("<IIiI", f.read(16))
        start = pos + 8 + rel
        assert (length, pos + 4 - cie_delta - 0xca6ed8, start, span) == (
            0x50, 0x39672c, 0x38e2e10, 2016)
        f.seek(start - 0x1000)
        body = f.read(span)
    print("FDE", hex(start), hex(start+span), sha256(body).hexdigest())
    ins = decode(body[0x38e3172-start:0x38e327c-start], 0x38e3172)
    assert [(i.mnemonic, i.op_str) for i in ins if 0x38e318a <= i.address < 0x38e31a6] == [
        ("mov", s) for s in ("r15, qword ptr [rsp + 0x10]", "r12, qword ptr [rsp + 0x18]",
                             "rax, qword ptr [rsp + 0x20]", "qword ptr [rsp + 0xe0], rax",
                             "rbp, qword ptr [rsp + 0x28]")]
    block = [i for i in ins if i.address >= 0x38e31d4]
    ref = trace(block, True)
    for j in range(4):
        print("output", j*32, *ref[0][32*j:32*(j+1)])
    print("target stores", ref[1])
    with TemporaryDirectory() as t:
        sections = build(Path(t), "first")
        assert sections == build(Path(t), "second")
    for fn, code in sections.items():
        print(fn, "two builds equal")
        seq = decode(code, 0)
        assert seq[-1].mnemonic == "ret"
        trial = trace(seq[:-1])
        print("stores", trial[1], "written", sum(n for _, n in trial[1]))
        score = compare(ref, trial)
        print("equal byte expressions /128, identical store schedule", score)
        assert score == (128, fn == "encode")
    for label, addr in [("omit first swap", 0x38e31db), ("omit last sign shift", 0x38e31ef)]:
        score = compare(trace([i for i in block if i.address != addr], True), trial)
        print(label, score)
        assert score == (120 if addr == 0x38e31db else 104, True)
    shifted = trial[1].copy()
    shifted[2] = (23, 8)
    assert compare(ref, (trial[0], shifted)) == (128, False)
    print("shifted payload store rejected")
    for a in (0, 2**63 - 1, 2**63, 2**64 - 1):
        for d in (0, 2**63 - 1, 2**63, 2**64 - 1):
            values = (a, 2**64 - 1, 0x8070605040302010, d)
            env = {0: 0}
            for terms, value in zip(inputs, values):
                env.update(zip(terms, value.to_bytes(8, "little")))
                env["sign(" + terms[-1] + ")"] = 255 * (value >> 63)
            expected = b"".join((v - (2**64 if j in (0, 3) and v >= 2**63 else 0))
                                .to_bytes(32, "big", signed=True) for j, v in enumerate(values))
            assert bytes(env[x] for x in ref[0]) == expected
    print("16 boundary combinations passed")
    swapped = trial[1].copy()
    swapped[0], swapped[1] = swapped[1], swapped[0]
    assert compare(ref, (trial[0], swapped)) == (128, False)
    print("reordered disjoint stores rejected")


if __name__ == "__main__":
    main()
