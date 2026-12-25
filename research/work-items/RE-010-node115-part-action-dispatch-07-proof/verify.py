"""Offline #115 scalar admission proof. Only independently built Rust runs."""
import hashlib
import itertools
import platform
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/node115-oracle-named-admission"
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("assertions required")


def extract():
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
        assert hashlib.sha256(f.read()).hexdigest() == PIN
        elf = ELFFile(f)

        def read(va, size):
            f.seek(next(elf.address_offsets(va, size)))
            return f.read(size)

        # CIE zPLR uses pcrel sdata4 for the initial PC.
        for addr, start, end in [(0x13542b0, 0x54cd990, 0x54ce59c),
                                 (0x1357a54, 0x552f980, 0x553019c)]:
            cie, delta, size = struct.unpack("<Iii", read(addr+4, 12))
            assert addr+4-cie == 0x103d604
            assert read(0x103d60c, 6) == b"\x01zPLR\0"
            assert read(0x103d61c, 1) == b"\x1b"
            assert addr+8+delta == start and start+size == end
            print(f"FDE {addr:#x} [{start:#x},{end:#x})")
        rel = {a: v for a, t, v in struct.iter_unpack(
            "<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
        return read(0x54cd990, 3084), read(0x552ff61, 5), rel


def check(data, caller, rel, verbose=False):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(data, 0x54cd990)}
    ins[0x552ff61] = next(md.disasm(caller, 0x552ff61))

    def at(pc, expected):
        i = ins[pc]
        actual = i.mnemonic + " " + i.op_str
        assert actual == expected, (hex(pc), actual, expected)
        if verbose:
            print(f"{pc:x} {i.bytes.hex()} {actual}")
        return i.operands[-1].imm

    def call(pc, slot, target):
        i = ins[pc]
        assert i.mnemonic == "call" and i.operands[0].mem.base == capstone.x86.X86_REG_RIP
        assert pc+i.size+i.disp == slot and rel[slot] == target
        if verbose:
            print(f"{pc:x} {i.bytes.hex()} call [{slot:#x}] RELATIVE {target:#x}")

    at(0x552ff61, "call 0x54cd990")
    at(0x54cd9a1, "mov qword ptr [rsp + 0x108], rcx")
    at(0x54cdb15, "cmp word ptr [rsp + 0x10], 0x1a2")
    at(0x54cdb2a, "movabs r12, 0x8000000000000000")
    at(0x54cdb24, "jne 0x54cdbf8")
    at(0x54cdb5c, "xor eax, eax")
    at(0x54cdb5e, "mov rcx, qword ptr [rsp + 0x108]")
    at(0x54cdb66, "cmp rax, qword ptr [rcx + 0x40]")
    at(0x54cdb6a, "jno 0x54cdc3b")
    at(0x54cdb70, "cmp qword ptr [rcx + 0x58], r12")
    at(0x54cdb74, "jne 0x54cdd22")
    at(0x54cdc3b, "mov rdx, qword ptr [rcx + 0x50]")
    first = at(0x54cdc3f, "cmp rdx, 0x65") - 1
    at(0x54cdc43, "jae 0x54cde0b")
    at(0x54cdc49, "mov rsi, qword ptr [rcx + 0x48]")
    at(0x54cdd18, "cmp qword ptr [rcx + 0x58], r12")
    at(0x54cdd1c, "je 0x54cdb7a")
    at(0x54cdd22, "mov rdx, qword ptr [rcx + 0x68]")
    second = at(0x54cdd26, "cmp rdx, 0x64")
    at(0x54cdd2a, "ja 0x54cde0b")
    at(0x54cdd33, "mov rsi, qword ptr [rcx + 0x60]")
    lanes = []
    for parse, mode, scaler, fail, key, insert in [
        (0x54cdc52, 0x54cdc96, 0x54cdca0, 0x54ce26b, 0x54cdce0, 0x54cdcfc),
        (0x54cdd3c, 0x54cdd81, 0x54cdd8b, 0x54ce3a2, 0x54cddcb, 0x54cdde2),
    ]:
        call(parse, 0x64e4e60, 0x43099f0)
        at(parse+6, "movzx eax, word ptr [rsp + 0x10]")
        at(parse+11, "cmp eax, 0x1a2")
        at(parse+16, "jne 0x54cde2e")
        m = at(mode, "mov edx, 2")
        digits = at(mode+5, "mov ecx, 6")
        call(scaler, 0x64e6468, 0x421e9d0)
        at(scaler+6, "cmp word ptr [rsp + 0x90], 0x1a2")
        at(scaler+16, f"jne {fail:#x}")
        k = at(key, "mov word ptr [rsp + 0x10], " + ("0" if not lanes else "0x100"))
        at(insert, "call 0x4dd9bd0")
        lanes.append((k, m, digits))
    at(0x54cdc68, "lea rax, [rsp + 0x14]")
    at(0x54cdc6d, "movups xmm0, xmmword ptr [rax]")
    at(0x54cdc7e, "movaps xmmword ptr [rsp + 0x1d0], xmm0")
    at(0x54cdc8e, "lea rsi, [rsp + 0x1d0]")
    at(0x54cdcb6, "mov rax, qword ptr [rsp + 0x98]")
    at(0x54cdcc7, "mov qword ptr [rsp + 0x88], rax")
    at(0x54cdcef, "lea rsi, [rsp + 0x10]")
    at(0x54cdcf4, "mov rdx, qword ptr [rsp + 0x88]")
    at(0x54cdb4c, "lea rdi, [rsp + 0x14]")
    at(0x54cdd13, "lea rdi, [rsp + 0x14]")
    at(0x54cdd30, "mov r12, rdi")
    at(0x54cdd52, "movups xmm0, xmmword ptr [r12]")
    at(0x54cdd69, "movaps xmmword ptr [rsp + 0x1d0], xmm0")
    at(0x54cdd79, "lea rsi, [rsp + 0x1d0]")
    at(0x54cdda1, "mov r12, qword ptr [rsp + 0x98]")
    at(0x54cddda, "lea rsi, [rsp + 0x10]")
    at(0x54cdddf, "mov rdx, r12")
    at(0x54cdcbe, "test rax, rax")
    at(0x54cdcc1, "je 0x54ce4ff")
    at(0x54ce4ff, "jmp 0x54ce48d")
    at(0x54cdda9, "test r12, r12")
    at(0x54cddb4, "je 0x54ce48d")
    at(0x54ce2d0, "jmp 0x54ce407")
    at(0x54ce402, "call 0x3d57b80")
    at(0x54ce485, "movaps xmmword ptr [rsp + 0x1b0], xmm0")
    refused = at(0x54ce4f5, "mov word ptr [rbx], 0xad")
    at(0x54cde96, "mov word ptr [rbx], ax")
    at(0x54cdb7a, "mov rax, qword ptr [rcx + 0x18]")
    oracle = at(0x54cdb7e, "cmp rax, 0x2710")
    at(0x54cdb84, "ja 0x54cde0f")
    at(0x54cddfd, "cmp rax, 0x2710")
    at(0x54cde03, "jbe 0x54cdb8a")
    at(0x54cde09, "jmp 0x54cde0f")
    at(0x54cdbb3, "mov rax, qword ptr [rcx + 0x38]")
    external = at(0x54cdbbf, "cmp rax, 0x2711") - 1
    at(0x54cdbc5, "jb 0x54cdf3b")
    at(0x54cdbcb, "mov word ptr [rbx], 0x158")
    limit = at(0x54cde0f, "mov word ptr [rbx], 0x158")
    return (first, second, oracle, external), lanes, refused, limit


def expected(row, bounds, lanes, refused, limit):
    # Outcomes are per parser invocation, skipping absent descriptors.
    calls = iter(row[4:])
    trace = ""
    values = [0, 0]
    for idx, (key, mode, digits) in enumerate(lanes):
        n = row[idx]
        if n is None:
            continue
        if n > bounds[idx]:
            return trace + f"e{limit}"
        trace += f"p{key}-{n} "
        outcome = next(calls)
        if outcome == 1:
            return trace + "e176"  # simulated 0xb0 forwarded from AX
        trace += f"s{mode}-{digits} "
        if outcome in (2, 3):
            return trace + f"e{refused}"
        values[idx] = 42
    if row[2] > bounds[2] or row[3] > bounds[3]:
        return trace + f"e{limit}"
    return trace + f"{values[0]} {values[1]}"


def compare(params):
    top = (1 << 64) - 1
    scalar = [None, 0, 100, 101, top]
    prices = [10000, 10001, top]
    rows = list(itertools.product(scalar, scalar, prices, prices, range(4), range(4)))
    inputs = "".join(" ".join(map(str, row)) + "\n" for row in rows)
    rust = ["rustc", "+1.95.0", "--edition=2021"]
    print(subprocess.check_output(rust[:2] + ["-V"], text=True).strip())
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        lib = Path(tmp) / "libnode115_oracle_named_admission.rlib"
        exe = Path(tmp) / "probe"
        subprocess.run(rust + ["--crate-name=node115_oracle_named_admission",
                       "--crate-type=rlib", SRC / "src/lib.rs", "-o", lib], check=True)
        subprocess.run(rust + [HERE / "probe.rs", "--extern",
                       f"node115_oracle_named_admission={lib}", "-o", exe], check=True)
        lines = subprocess.check_output([exe], text=True, input=inputs).splitlines()
    assert len(lines) == len(rows)
    for row, line in zip(rows, lines):
        want = expected(row, *params)
        assert line == want, (row, line, want)
    print(len(rows), "Rust traces and results matched static branch model")


if __name__ == "__main__":
    print("Python", platform.python_version(), "Capstone", capstone.__version__,
          "pyelftools", elftools.__version__)
    data, caller, rel = extract()
    print("verified", PIN)
    params = check(data, caller, rel, True)
    for pc, offset in [(0x54cdc43, 1), (0x54cdd86, 1), (0x54ce4f5, 3)]:
        altered = bytearray(data)
        altered[pc - 0x54cd990 + offset] ^= 1
        try:
            check(altered, caller, rel)
        except AssertionError as err:
            assert err.args[0][0] == hex(pc)
            print("rejected mutation", err)
        else:
            raise AssertionError(hex(pc))
    compare(params)
