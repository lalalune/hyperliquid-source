"""Static branch reduction only. The only executable built and run is our Rust probe."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import struct
import subprocess

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("checks require Python assertions")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/tagged-dispatch"
WORK.mkdir(parents=True, exist_ok=True)
TARGET = ROOT / "artifacts/node/115/hl-node"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLERS = (0x2afcf40, 0x2afd080)
COUNT = 0x2b77ea0
REPORT = 0x161dc50
MASK = (1 << 64) - 1
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def decode(start, data):
    code = {i.address - start: i for i in md.disasm(data, start)}
    assert sum(i.size for i in code.values()) == len(data)
    return code


def rip(i):
    assert i.reg_name(i.operands[-1].mem.base) == "rip"
    return i.address + i.size + i.disp


def shape(code, offset, expected):
    for text in expected:
        i = code[offset]
        assert f"{i.mnemonic} {i.op_str}" == text, hex(i.address)
        offset += i.size
    return offset


def read_target():
    assert sha256(TARGET.read_bytes()).hexdigest() == DIGEST
    print("RE-001 #3906 node #115", DIGEST, "Capstone", capstone.__version__, flush=True)
    bodies = {}
    with TARGET.open("rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        eh = elf.get_section_by_name(".eh_frame")
        for start, size, fde, cie in [
            (CALLERS[0], 319, 0x117ce34, 0x103d604),
            (CALLERS[1], 319, 0x117ce6c, 0x103d604),
            (COUNT, 69, 0xd7f064, 0xca6ed8),
            (REPORT, 60, 0xcbe204, 0xca6ed8),
        ]:
            f.seek(eh["sh_offset"] + fde - eh["sh_addr"])
            length, back, rel, extent = struct.unpack("<IIiI", f.read(16))
            assert length >= 12 and fde + 4 - back == cie
            assert (fde + 8 + rel, extent) == (start, size)
            assert 0 <= start - text["sh_addr"] <= text["sh_size"] - size
            f.seek(text["sh_offset"] + start - text["sh_addr"])
            bodies[start] = f.read(size)
            print(f"FDE {fde:#x} {start:#x}+{size} sha256={sha256(bodies[start]).hexdigest()}", flush=True)
        slots = {0x64df898: REPORT, 0x64df498: 0x141e264, 0x64df480: 0x6355830}
        rela = elf.get_section_by_name(".rela.dyn")
        assert {a: v for a, info, v in struct.iter_unpack("<QQq", rela.data())
                if info == 8 and a in slots} == slots
        report = decode(REPORT, bodies[REPORT])
        shape(report, 0, [
            "sub rsp, 0x28", "lea rax, [rdi + 8]", "mov qword ptr [rsp + 8], rax",
            "mov rax, qword ptr [rip + 0x4ec1a64]", "mov qword ptr [rsp + 0x10], rax",
            "mov qword ptr [rsp + 0x18], rdi", "mov qword ptr [rsp + 0x20], rax"])
        literal = rip(report[0x23])
        assert report[0x23].mnemonic == "lea" and literal == 0x440fba
        assert shape(report, 0x31, ["lea rsi, [rsp + 8]"]) == 0x36
        assert report[0x36].mnemonic == "call"
        ro = elf.get_section_by_name(".rodata")
        f.seek(ro["sh_offset"] + literal - ro["sh_addr"])
        msg = b'"advance out of bounds: the len is \xc0\x12 but advancing by \xc0\x00'
        assert f.read(len(msg)) == msg
        print(hex(literal), msg, flush=True)
    return bodies


def check_edges(code):
    assert shape(code, 0, ["push r15", "push r14", "push rbx", "sub rsp, 0x40",
                           "mov rbx, rdi"]) == 12
    assert shape(code, 0xf7, ["mov rdi, rsi", "mov rbx, rdx"]) == 0xfd
    assert (code[0xfd].mnemonic, code[0xfd].op_str) == ("call", hex(COUNT))
    assert shape(code, 0x102, ["mov qword ptr [rsp + 0x20], rbx",
                               "mov qword ptr [rsp + 0x28], rax",
                               "lea rdi, [rsp + 0x20]"]) == 0x111
    assert shape(code, 0x4a, ["xor edi, edi", "mov rsi, rdx"]) == 0x4f
    assert shape(code, 0x57, ["mov r15, rsi", "mov r14, rdx", "mov rdi, rdx"]) == 0x60
    assert shape(code, 0x77, ["mov eax, 1"]) == 0x7c
    for off, slot in [(0x111, 0x64df898), (0x4f, 0x64df498), (0x60, 0x64df480)]:
        assert code[off].mnemonic == "call" and rip(code[off]) == slot
    for off, i in code.items():
        if off <= 0x60 or off == 0x77 or 0xf7 <= off <= 0x111:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}", flush=True)


def reduce_path(code, row, helper=False):
    # Restrict the static dataflow to the two register-only count expressions.
    tag, left, right, cap, n = row
    base = "rdi" if helper else "rsi"
    values = {"rdx": n, "1": 1, f"qword ptr [{base}]": tag,
              f"qword ptr [{base} + 0x10]": left, f"qword ptr [{base} + 0x18]": right,
              f"qword ptr [{base} + 0x28]": cap}
    pc = 0 if helper else 12
    for _ in range(32):
        if not helper and pc in (0x4a, 0x57, 0x77, 0xf7):
            return pc, values["rax"]
        op, args, pc = code[pc]
        if op == "ret" and helper:
            return values["rax"]
        if op.startswith("j"):
            if {"je": zero, "jne": not zero, "jb": borrow, "jbe": borrow or zero,
                    "jns": not sign, "jmp": True}[op]:
                pc = args
            continue
        dst, src = args
        if op == "xor" and dst == src == "eax":
            values["rax"] = 0
            zero, borrow, sign = True, False, False
            continue
        a = values["rax"] & 0xffffffff if dst == "eax" else values.get(dst)
        b = values[src]
        if op in ("sub", "cmp", "test"):
            result = a & b if op == "test" else (a - b) & MASK
            zero, borrow, sign = result == 0, op != "test" and a < b, result >= 2**63
            if op == "sub":
                values[dst] = result
        elif op == "mov":
            values[dst] = b
        elif op in ("cmovae", "cmovb"):
            if borrow == (op == "cmovb"):
                values[dst] = b
        else:
            raise ValueError(op)
    raise ValueError("unexpected path")


def expression(code):
    start = code[0].address
    return {k: (i.mnemonic, int(i.op_str, 16) - start if i.mnemonic.startswith("j")
                else i.op_str.split(", "), k + i.size) for k, i in code.items()}


def compare(code, helper, rows, rust):
    counts = Counter()
    mismatches = 0
    for row, actual in zip(rows, rust, strict=True):
        edge, inline = reduce_path(code, row)
        separate = reduce_path(helper, row, True)
        assert inline == separate
        expected = {0x4a: "overflow", 0x57: "allocate", 0x77: "empty",
                    0xf7: f"bounds {row[-1]} {separate}"}[edge]
        counts[expected.split()[0]] += 1
        if actual != expected:
            if not mismatches:
                print("first difference", row, "Rust", actual, "static", expected, flush=True)
            mismatches += 1
    print(len(rows), dict(counts), "mismatches", mismatches, flush=True)
    assert len(counts) == 4
    return mismatches


def main():
    bodies = read_target()
    helper = expression(decode(COUNT, bodies[COUNT]))
    rows = []
    vectors = HERE.parent / "RE-001-node115-tagged-count/vectors.tsv"
    for line in vectors.read_text().splitlines():
        *fields, count = map(int, line.split())
        for n in sorted({0, 1, 2**63 - 1, 2**63, MASK, count, max(0, count-1), min(MASK, count+1)}):
            rows.append((*fields, n))
    lib = WORK / "libnode115_tagged_count.rlib"
    rustc = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), flush=True)
    subprocess.run(rustc + ["--crate-type=rlib", "--crate-name=node115_tagged_count",
                            ROOT / "src/node115-tagged-count/lib.rs", "-o", lib], check=True)
    subprocess.run(rustc + [HERE / "check.rs", "--extern", f"node115_tagged_count={lib}",
                            "-o", WORK / "check"], check=True)
    data = "".join(" ".join(map(str, row)) + "\n" for row in rows)
    rust = subprocess.check_output([WORK / "check"], text=True, input=data).splitlines()
    for start in CALLERS:
        code = decode(start, bodies[start])
        check_edges(code)
        assert compare(expression(code), helper, rows, rust) == 0
    bad = bytearray(bodies[CALLERS[0]])
    assert bad[0x3f:0x41] == b"\x0f\x82"
    bad[0x40] = 0x86
    print("corrupt copy 0x2afcf7f jb -> jbe", flush=True)
    failures = compare(expression(decode(CALLERS[0], bad)), helper, rows, rust)
    assert failures == 2058  # one equality case per frozen vector


if __name__ == "__main__":
    main()
