"""Run from repository root. Read #115 and Rust objects as data only."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs

if not __debug__:
    raise SystemExit("Checks require Python without -O")
here = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(data, start):
    block = list(md.disasm(data, start))
    assert sum(i.size for i in block) == len(data)
    for i in block:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return block


def target():
    with open("artifacts/node/115/hl-node", "rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == digest
        print("RE-011 #3922 node115", digest)

        def read(offset, n):
            f.seek(offset)
            return f.read(n)

        hdr = 0xb9ea40
        assert read(hdr, 4).hex() == "011b033b"
        rel, entry = struct.unpack("<ii", read(hdr + 12 + 8 * 35025, 8))
        start = hdr + rel
        fde = hdr + entry
        pc, size = struct.unpack("<iI", read(fde + 8, 8))
        assert start == fde + 8 + pc == 0x2a07040 and size == 10343
        print(f"FDE {fde:#x} [{start:#x},{start+size:#x})")

        def site(a, b):
            assert start <= a < b <= start + size
            return decode(read(a - 0x1000, b - a), a)

        site(start, 0x2a0706b)
        site(0x2a07339, 0x2a0735e)
        site(0x2a0746f, 0x2a074c3)
        ins = {i.address: i for i in site(0x2a07789, 0x2a07877)}
        assert ins[0x2a077ac].op_str == "0x2a0782a"
        return ins


def project(block, source, compiled=False):
    # Symbolic byte origins for the straight-line moves only.
    stack = {}
    output = {}
    regs = {}
    for i in block:
        if i.mnemonic in ("lea", "jmp", "ret"):
            continue
        assert i.mnemonic in ("mov", "movzx", "movups", "movaps", "movapd", "movupd")
        dst, src = i.operands

        def addr(op):
            assert not op.mem.index
            return i.reg_name(op.mem.base), op.mem.disp

        def reg(op):
            name = i.reg_name(op.reg)
            return "a" if name in ("rax", "eax", "ax", "al") else name

        if src.type == cs.CS_OP_MEM:
            base, off = addr(src)
            if base == ("rsi" if compiled else "rax"):
                off += source
            else:
                assert base == "rsp" and not compiled
            values = [stack.get(j, j - source if source <= j < source + 24 else None)
                      for j in range(off, off + src.size)]
        elif src.type == cs.CS_OP_IMM:
            assert src.size == 1
            values = [f"tag={src.imm:#x}"]
        else:
            values = regs[reg(src)][:src.size]
        if dst.type == cs.CS_OP_REG:
            regs[reg(dst)] = values
        else:
            base, off = addr(dst)
            assert len(values) == dst.size
            assert base in (("rdi",) if compiled else ("rsp", "rcx"))
            into = stack if base == "rsp" else output
            for j, v in enumerate(values, off):
                if j in into:
                    assert into[j] == v
                    print("repeated identical store", j, v)
                into[j] = v
    print("output byte origins", dict(sorted(output.items())))
    return output


def build(tmp, control):
    obj = tmp / "layout.o"
    flags = ["--cfg", "packed_control"] if control else []
    subprocess.run(["rustc", "--target", "x86_64-unknown-linux-gnu", "--emit=obj",
                    "--crate-type=lib", "-O", *flags, here / "layout.rs", "-o", obj], check=True)
    for name in (["message"] if control else ["account", "message"]):
        raw = tmp / "section"
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text." + name, obj, raw], check=True)
        print("packed_control" if control else "candidate", name)
        block = decode(raw.read_bytes(), 0)
        assert block[-1].mnemonic == "ret"
        yield name, project(block, 0, True)


def main():
    ins = target()
    expected = {}
    for name, begin, source, tag, offset, length in [
        ("account", 0x2a0778d, 0x6bc, 17, 1, 20),
        ("message", 0x2a07808, 0x590, 30, 8, 24),
    ]:
        print("target", name)
        end = 0x2a077ae if name == "account" else 0x2a0782a
        block = [i for a, i in ins.items() if begin <= a < end or a >= 0x2a0782a]
        out = project(block, source)
        assert set(out) == set(range(32))
        expected[name] = {k: v for k, v in out.items() if v is not None}
        assert expected[name] == {0: f"tag={tag:#x}", **dict(enumerate(range(length), offset))}
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        for name, actual in build(tmp, True):
            assert actual != expected[name] and actual[1] == 0
            print("REJECT packed message")
        for _ in range(2):
            for name, actual in build(tmp, False):
                assert actual == expected[name]
                print("PASS", name, len(actual))
                for k in (0, 1, len(actual) - 1):
                    key = sorted(actual)[k]
                    assert {**actual, key: -1} != expected[name]
                print("REJECT corrupt tag, first and last payload origins")


if __name__ == "__main__":
    main()
