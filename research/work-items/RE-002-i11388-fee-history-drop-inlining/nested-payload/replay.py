"""RE-002 #11388 Linux AMD64 static branch projection. MIT."""
import contextlib
import io
import itertools
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()):
    parent = runpy.run_path(str(here.parent / "error-dispatch/replay.py"))
assert __debug__
print("RE-002 #11388 #115", parent["digest"])
inner = parent["frame"](0x11672dc, 0x29f1c10, 226, 0x24d658)
parent["show"](inner)
outer = parent["drop"]
for start, end in [(0x29ef372, 0x29ef3a7), (0x29ef470, 0x29ef47d)]:
    parent["show"](outer, start, end)
code = outer | inner
mask = (1 << 64) - 1


def trace(tag, word, field, ins):
    # Synthetic addresses only. Stack saves/restores cannot affect projected arguments.
    pc = parent["targets"][tag]
    reg = {"rdi": 0x1000}
    mem = {0x1010: word, 0x1018: field, 0x1020: 77, 0x1028: 88, field+32: 99}
    for _ in range(48):
        if pc == 0x29ef3a7:
            return "outer_dynamic"
        if pc == 0x29f1c79:
            assert reg["rdi"] == 0x1010
            return "inner_dynamic"
        i = ins[pc]
        pc += i.size
        op = i.mnemonic
        args = i.op_str.split(", ")
        dst = args[0].replace("ecx", "rcx").replace("edx", "rdx")

        def rhs():
            if "[" in args[1]:
                m = i.operands[1].mem
                addr = reg[i.reg_name(m.base)] + m.disp
                return addr if op == "lea" else mem[addr]
            if args[1] == "edx":
                return reg.get("rdx", 0)
            return reg[args[1]] if args[1] in reg else int(args[1], 0)

        if op in ("pop", "push"):
            continue
        if op in ("mov", "movabs", "lea", "cmovae"):
            if op != "cmovae" or not carry:
                reg[dst] = rhs()
        elif op in ("add", "sub", "cmp", "test", "xor"):
            a, b = reg.get(dst, 0), rhs()
            result = {"add": a+b, "sub": a-b, "cmp": a-b, "test": a&b, "xor": a^b}[op]
            carry = result < 0 or result > mask
            zero = (result & mask) == 0
            sign = bool(result & (1 << 63))
            if op in ("add", "sub", "xor"):
                reg[dst] = result & mask
        elif op == "bt":
            carry = bool(reg[dst] & (1 << (rhs() % 64)))
        elif op == "ret":
            return "return"
        elif op == "jmp" and dst == "rcx":
            assert [reg[r] for r in ("rcx", "rdi", "rsi", "rdx")] == [99, 0x1030, 77, 88]
            return "callback"
        elif op == "jmp" and "[" in dst:
            assert pc+i.disp == 0x64df4a0
            assert [reg[r] for r in ("rdi", "rsi", "rdx")] == [77, field, 0]
            return "release"
        elif op == "jmp":
            pc = int(dst, 0)
        elif op.startswith("j"):
            if {"jb": carry, "jae": not carry, "je": zero, "jne": not zero,
                    "ja": not carry and not zero, "js": sign, "jns": not sign}[op]:
                pc = int(dst, 0)
        else:
            raise ValueError(i.mnemonic)
    raise ValueError("no terminal")


cases = list(itertools.product([3, 15], [*range(53), 1 << 63, mask],
                               [0, 1, (1 << 63)-1, 1 << 63, mask]))
data = "".join("%d %d %d\n" % row for row in cases)
print(subprocess.check_output(["rustc", "-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    binaries = []
    for n in range(2):
        exe = Path(tmp) / str(n)
        subprocess.run(["rustc", "--edition=2021", "-O", str(here/"model.rs"), "-o", exe], check=True)
        binaries.append(exe.read_bytes())
        expected = subprocess.check_output([exe], input=data, text=True).splitlines()
    assert binaries[0] == binaries[1]
    print("two identical model builds")


def compare(ins):
    for row, outcome in zip(cases, expected, strict=True):
        assert trace(*row, ins) == outcome, row


compare(code)
for tag in [3, 15]:
    for word in [*range(53), 1 << 63, mask]:
        print(tag, word, *[v for row, v in zip(cases, expected) if row[:2] == (tag, word)])
print("passed", len(cases))
for va, offset, bit in [(0x29ef388, 3, 1), (0x29f1c1e, 4, 64), (0x29f1c64, 0, 1)]:
    buf = bytearray(code[va].bytes)
    buf[offset] ^= bit
    changed, = parent["decoder"].disasm(bytes(buf), va)
    parent["reject"](hex(va)+" "+buf.hex(), compare, code | {va: changed})
