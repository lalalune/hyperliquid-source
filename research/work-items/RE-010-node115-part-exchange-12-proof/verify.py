"""Offline RE-010 #3919. Only the independently built Rust probe runs."""
import hashlib
import struct
import subprocess as sp
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = Path("artifacts/node/115/hl-node")
SOURCE = Path("src/node115-outcome-fraction-scale/lib.rs")
START = 0x3bf2be0
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(body, start):
    ins = {i.address: i for i in MD.disasm(body, start)}
    check(sum(i.size for i in ins.values()) == len(body), "incomplete decode")
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}")


def frame(elf, off, start, end):
    # This capture's common zPLR CIE encodes pcrel sdata4 starts.
    section = elf.get_section_by_name(".eh_frame")
    elf.stream.seek(section["sh_offset"] + off - section["sh_addr"])
    size, back, delta, span = struct.unpack("<IIiI", elf.stream.read(16))
    check(size >= 12 and off + 4 - back == 0x103d604, "FDE CIE")
    check((off + 8 + delta, span) == (start, end - start), "FDE extent")
    text = elf.get_section_by_name(".text")
    pos = start - text["sh_addr"]
    check(0 <= pos < pos + span <= text["sh_size"], "text range")
    elf.stream.seek(text["sh_offset"] + pos)
    body = elf.stream.read(span)
    check(len(body) == span, "short text")
    print(f"FDE {off:#x} [{start:#x},{end:#x}) {span} {hashlib.sha256(body).hexdigest()}")
    return body


def slot(i):
    check(i.mnemonic == "call" and i.bytes[:2] == b"\xff\x15", "indirect call")
    return i.address + i.size + i.disp


def image():
    with TARGET.open("rb") as f:
        check(hashlib.file_digest(f, "sha256").hexdigest() == SHA, "node digest")
        f.seek(0)
        elf = ELFFile(f)
        rel = {a: (kind, add) for a, kind, add in struct.iter_unpack(
            "<QQq", elf.get_section_by_name(".rela.dyn").data())
            if a in (0x64e7aa0, 0x64e7f30, 0x64df508)}
        check(rel == {0x64e7aa0: (8, START), 0x64e7f30: (8, 0x449bd50),
                      0x64df508: (7 << 32 | 6, 0)}, "relocations")
        check(elf.get_section_by_name(".dynsym").get_symbol(7).name == "memcpy", "copy")
        print("RELATIVE 64e7aa0 -> 3bf2be0, 64e7f30 -> 449bd50, GLOB_DAT 64df508 memcpy")
        for off, start, end, site in [
            (0x118b078, 0x2c20a90, 0x2c219c2, 0x2c20cdd),
            (0x135914c, 0x5551d00, 0x5552cb4, 0x5551f4d),
            (0x13591a0, 0x5552cc0, 0x5553c74, 0x5552f0d),
        ]:
            call = decode(frame(elf, off, start, end), start)[site]
            check(slot(call) == 0x64e7aa0, "caller")
            show(call)
        return frame(elf, 0x1242450, START, 0x3bf442e)


def inspect(body, log):
    code = decode(body, START)

    def sequence(pc, expected):
        for op in expected:
            i = code[pc]
            check(i.mnemonic + " " + i.op_str == op, f"{pc:x} expected {op}")
            pc += i.size
        return pc

    sequence(0x3bf2ed8, [
        "mov edi, 0x5f5e100", "mov qword ptr [rsp + 0x58], rcx",
        "sub rdi, rcx", "cmovb rdi, rax", "mov qword ptr [rsp + 0x200], rdi"])
    sequence(0x3bf3436, [
        "add rsp, 0x20", "cmp dword ptr [rsp + 0x500], 2", "je 0x3bf35ab",
        "mov rdx, qword ptr [rsp + 0x760]", "mov rsi, qword ptr [rsp + 0x58]",
        "test rsi, rsi", "mov qword ptr [rsp + 0x28], rdx", "je 0x3bf34bf"])
    sequence(0x3bf3738, [
        "add rsp, 0x20", "cmp dword ptr [rsp + 0x500], 2",
        "mov rbx, qword ptr [rsp + 0x200]", "je 0x3bf3873",
        "mov rdx, qword ptr [rsp + 0x760]", "cmp qword ptr [rsp + 0x58], 0x5f5e0ff",
        "mov qword ptr [rsp + 0x28], rdx", "jbe 0x3bf376f",
        "xor r14d, r14d", "jmp 0x3bf379b"])
    check(sequence(0x3bf34bf, ["xor r14d, r14d"]) == 0x3bf34c2, "first zero")
    for start, reg, end in [(0x3bf345f, "rsi", 0x3bf348b), (0x3bf376f, "rbx", 0x3bf379b)]:
        check(sequence(start, [
            "movabs rax, 0x8000000000000000", "lea rcx, [rax - 2]",
            f"mov rax, {reg}", "mul rdx", "mov r14, rax", "seto al",
            "cmp r14, rcx", "mov ecx, 0", "cmova r14, rcx", "test al, al",
            "cmovne r14, rcx"]) == end, "multiply end")
    sequence(0x3bf348b, ["jmp 0x3bf34c2"])
    for pc in (0x3bf3430, 0x3bf3732):
        check(slot(code[pc]) == 0x64e7f30, "producer")
    for pc in (0x3bf358d, 0x3bf3862):
        check(slot(code[pc]) == 0x64df508, "row copy")
    sequence(0x3bf3520, ["mov rax, qword ptr [rsp + 0x58]", "mov qword ptr [rsp + 0x4a8], rax"])
    sequence(0x3bf37f9, ["mov qword ptr [rsp + 0x4a8], rbx"])
    for pc in (0x3bf352d, 0x3bf3801):
        sequence(pc, ["mov rax, qword ptr [rsp + 0x28]", "mov qword ptr [rsp + 0x4b0], rax",
                      "mov qword ptr [rsp + 0x4b8], r14"])
    if log:
        for i in code.values():
            if any(a <= i.address < b for a, b in [
                (0x3bf2ed8, 0x3bf2ef1), (0x3bf3430, 0x3bf348d), (0x3bf34bf, 0x3bf34c2),
                (0x3bf3520, 0x3bf3542), (0x3bf3571, 0x3bf3593), (0x3bf3732, 0x3bf379b),
                (0x3bf37f9, 0x3bf3816), (0x3bf3846, 0x3bf3868)]):
                show(i)
    return (code[0x3bf345f].operands[1].imm + code[0x3bf3469].disp) % (1 << 64)


def controls(body):
    # Change the actual instruction bytes after the whole-file check.
    for pc, offset, old, new in [(0x3bf3469, 3, 0xfe, 0xff),
                                 (0x3bf3481, 2, 0x47, 0x43),
                                 (0x3bf3797, 2, 0x45, 0x44)]:
        damaged = bytearray(body)
        index = pc - START + offset
        check(damaged[index] == old, "mutation site")
        damaged[index] = new
        try:
            inspect(bytes(damaged), False)
        except ValueError as error:
            check(str(error).startswith(f"{pc:x} expected "), "wrong rejection")
            print(f"rejected {old:02x}->{new:02x} {error}")
        else:
            raise ValueError("corruption accepted")


def compare(limit):
    rows = []
    expected = []
    modulus = 1 << 64
    # Keep binary64 fixtures away from the truncation boundary.
    for first in [0, 1, 2, 3, 90000, 50000000, 99999997, 99999998,
                  99999999, 100000000, 100050000]:
        weights = (first, max(100000000 - first, 0))
        bits, = struct.unpack("<Q", struct.pack("<d", (first + 0.25) / 100000000))
        for side, weight in enumerate(weights):
            edge = limit // max(1, weight)
            for factor in sorted({0, 1, edge - 1, edge, edge + 1, (1 << 63) + 1, modulus - 1}):
                factors = [7, 11]
                factors[side] = factor
                rows.append(f"{bits} {factors[0]} {factors[1]}")
                pair = []
                for w, f in zip(weights, factors):
                    high, low = divmod(w * f, modulus)
                    pair.append(0 if high or low > limit else low)
                expected.append(" ".join(map(str, pair)))
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        lib = root / "libscale.rlib"
        probe = root / "probe.rs"
        probe.write_text("""
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let x = f64::from_bits(fields.next().unwrap());
        let [a,b] = scale::fine_products(x, fields.next().unwrap(), fields.next().unwrap());
        println!("{a} {b}");
    }
}
""")
        rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
        sp.run(rust + ["--crate-name=scale", "--crate-type=rlib", SOURCE, "-o", lib], check=True)
        sp.run(rust + [probe, "--extern", f"scale={lib}", "-o", root / "probe"], check=True)
        actual = sp.check_output([root / "probe"], input="\n".join(rows)+"\n", text=True).splitlines()
    for row, got, want in zip(rows, actual, expected, strict=True):
        check(got == want, f"{row} got {got} expected {want}")
    for index in (17, 18, 19, 33, -1):
        print("bits factors", rows[index], "->", actual[index])
    print(f"PASS limit={limit} pairs={len(rows)} fields={2*len(rows)} mismatches=0")


if __name__ == "__main__":
    print("RE-010 #3919 node #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    print(sp.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    print("lib.rs", hashlib.sha256(SOURCE.read_bytes()).hexdigest())
    body = image()
    limit = inspect(body, True)
    controls(body)
    compare(limit)
