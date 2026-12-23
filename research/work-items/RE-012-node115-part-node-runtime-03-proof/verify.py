"""Static #115 control-flow comparison. Run from the checkout root."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3927 node #115", digest, "capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
start, end = 0x5a82670, 0x5a89535
with target.open("rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == digest
    elf = ELFFile(f)

    def read(section, va, size):
        s = elf.get_section_by_name(section)
        off = va - s["sh_addr"]
        assert 0 <= off <= s["sh_size"] - size
        f.seek(s["sh_offset"] + off)
        return f.read(size)

    for fde, lo, hi in [(0x13aa93c, start, end),
                        (0x13aa9f0, 0x5a897e0, 0x5a8a1cc),
                        (0x13a294c, 0x5a3c400, 0x5a3c554)]:
        delta, size = struct.unpack("<iI", read(".eh_frame", fde + 8, 8))
        assert fde + 8 + delta == lo and lo + size == hi
        print(f"FDE {fde:x} [{lo:x},{hi:x}) {size}")
    body = read(".text", start, end - start)

ins = {i.address: i for i in md.disasm(body, start)}
assert sum(i.size for i in ins.values()) == len(body)
print("owner instructions", len(ins))
for pc, i in ins.items():
    if (0x5a84329 <= pc < 0x5a84490 or 0x5a84537 <= pc < 0x5a8454a
            or pc in (0x5a828cd, 0x5a885db, 0x5a88649, 0x5a888ba)):
        print(f"{pc:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}")
for pc, dest in [(0x5a828cd, 0x5a84374), (0x5a885db, 0x5a842a9),
                 (0x5a88649, 0x5a842a9), (0x5a8438a, 0x5a897e0),
                 (0x5a84455, 0x5a3c400), (0x5a84545, 0x5a888ba)]:
    assert ins[pc].operands[0].imm == dest
for pc, slot in [(0x5a8442c, 0x64e4f98), (0x5a84446, 0x64e4fa0)]:
    assert pc + ins[pc].size + ins[pc].operands[0].mem.disp == slot

# Reduce moves unrelated to control to fallthrough. Preserve instruction
# lengths, branch destinations, compare constants and both decrement sites.
def decode(code):
    ops = {}
    for i in md.disasm(code, 0x5a84329):
        m = i.mnemonic
        arg = None
        if m in ("je", "jne", "jmp", "cmp"):
            arg = i.operands[-1].imm
        if m in ("cmp", "test"):
            arg = (i.reg_name(i.operands[0].reg), arg)
        ops[i.address] = (i.address + i.size, m, arg)
    return ops


def walk(ops, tag, owner=None, state=None, counts=(2, 2)):
    regs = {"r14b": tag, "rax": owner, "eax": state}
    pc = 0x5a84329 if owner is not None else 0x5a8438f
    cleanup = 0
    decrements = 0
    calls = []
    z = None
    for _ in range(80):
        if pc == 0x5a8438a:
            return bytes((1, 0, 0)), calls
        if pc == 0x5a84537:
            return bytes((4, cleanup, 0)), calls
        if pc in (0x5a84490, 0x5a8779e):
            assert decrements in (0, 2)
            if pc == 0x5a84490:
                return bytes((3, cleanup, tag)), calls
            return bytes((2, cleanup, 0)), calls
        nxt, m, a = ops[pc]
        if m in ("cmp", "test"):
            reg, imm = a
            assert regs[reg] is not None
            z = regs[reg] == (0 if m == "test" else imm)
        elif m == "lock dec":
            cleanup = 1
            z = counts[decrements] == 1
            decrements += 1
        elif m == "call":
            calls.append(pc)
            if pc == 0x5a84455:
                cleanup = 2
            z = None
        elif m == "jmp":
            nxt = a
        elif m in ("je", "jne"):
            assert z is not None
            if z == (m == "je"):
                nxt = a
        else:
            assert m in ("mov", "lea", "movzx", "movups", "movaps", "movdqu", "movdqa")
        pc = nxt
    raise AssertionError("unexpected loop")


code = body[0x5a84329-start:0x5a84490-start]
ops = decode(code)
expected = bytearray()
for tag in range(256):
    for owner in (0, 1, 1 << 32, 2**64 - 1):
        expected.extend(walk(ops, tag, owner=owner)[0])
    for state in range(256):
        expected.extend(walk(ops, tag, state=state)[0])
for counts in [(1, 1), (1, 2), (2, 1), (2, 2)]:
    row, calls = walk(ops, 0x44, state=0, counts=counts)
    assert calls == [pc for pc, n in zip((0x5a8442c, 0x5a84446), counts) if n == 1]
    print("counts", counts, "calls", [hex(pc) for pc in calls])

rustc = ["rustc", "+1.95.0", "--edition=2021", "-O"]
print(subprocess.check_output(rustc + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = tmp + "/libnode115_bootstrap_range.rlib"
    subprocess.run(rustc + ["--crate-type=rlib", "--crate-name=node115_bootstrap_range",
                            "src/node115-bootstrap-range/lib.rs", "-o", lib], check=True)
    subprocess.run(rustc + [packet / "probe.rs", "--extern",
                            "node115_bootstrap_range=" + lib, "-o", tmp + "/probe"], check=True)
    actual = subprocess.check_output([tmp + "/probe"])
assert actual == expected
print("dispatch 1024 worker 65536 mismatches 0 sha256", hashlib.sha256(actual).hexdigest())
for addr, tag, state in [(0x5a84398, 0x45, 0), (0x5a8440f, 0x44, 3)]:
    corrupt = bytearray(code)
    offset = addr - 0x5a84329 + ins[addr].imm_offset
    corrupt[offset] ^= 1
    got = walk(decode(bytes(corrupt)), tag, state=state)[0]
    pos = 3 * (260 * tag + 4 + state)
    good = actual[pos:pos+3]
    assert got != good
    print(f"rejected immediate XOR 1 at {0x5a84329+offset:x}", good.hex(), "->", got.hex())
