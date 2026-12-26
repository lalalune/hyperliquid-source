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
    print("RE-001 #3906 node #115", DIGEST, "Capstone", capstone.__version__)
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
            print(f"FDE {fde:#x} {start:#x}+{size} sha256={sha256(bodies[start]).hexdigest()}")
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
        print(hex(literal), msg)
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
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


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
                print("first difference", row, "Rust", actual, "static", expected)
            mismatches += 1
    print(len(rows), dict(counts), "mismatches", mismatches)
    assert len(counts) == 4
    return mismatches


EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 Capstone 5.0.7', 'FDE 0x117ce34 0x2afcf40+319 sha256=18c2cf02111651b12a69378285acd5c24c04f9dcae31aefb935a35807f713710', 'FDE 0x117ce6c 0x2afd080+319 sha256=116f6870834917e395a05d19523c4591e44a2988276be5e60d5ede6cc00cddeb', 'FDE 0xd7f064 0x2b77ea0+69 sha256=1b7701b64e3f85801c9ee03ff1b4f5882c2cf90f520e99d0929fc010fd9304f3', 'FDE 0xcbe204 0x161dc50+60 sha256=ba3c458ba79ad37847317f2c9a7906cc408bd72bdfe42dbab4d0c29eeb19a4b4', '0x440fba b\'"advance out of bounds: the len is \\xc0\\x12 but advancing by \\xc0\\x00\'', 'rustc 1.95.0 (59807616e 2026-04-14)', '2afcf40 4157 push r15', '2afcf42 4156 push r14', '2afcf44 53 push rbx', '2afcf45 4883ec40 sub rsp, 0x40', '2afcf49 4889fb mov rbx, rdi', '2afcf4c 488b06 mov rax, qword ptr [rsi]', '2afcf4f 4885c0 test rax, rax', '2afcf52 7415 je 0x2afcf69', '2afcf54 83f801 cmp eax, 1', '2afcf57 7516 jne 0x2afcf6f', '2afcf59 488b4e10 mov rcx, qword ptr [rsi + 0x10]', '2afcf5d 31c0 xor eax, eax', '2afcf5f 482b4e18 sub rcx, qword ptr [rsi + 0x18]', '2afcf63 480f43c1 cmovae rax, rcx', '2afcf67 eb08 jmp 0x2afcf71', '2afcf69 488b4618 mov rax, qword ptr [rsi + 0x18]', '2afcf6d eb02 jmp 0x2afcf71', '2afcf6f 31c0 xor eax, eax', '2afcf71 488b4e28 mov rcx, qword ptr [rsi + 0x28]', '2afcf75 4839c1 cmp rcx, rax', '2afcf78 480f42c1 cmovb rax, rcx', '2afcf7c 4839d0 cmp rax, rdx', '2afcf7f 0f82b2000000 jb 0x2afd037', '2afcf85 4885d2 test rdx, rdx', '2afcf88 790b jns 0x2afcf95', '2afcf8a 31ff xor edi, edi', '2afcf8c 4889d6 mov rsi, rdx', '2afcf8f ff1503259e03 call qword ptr [rip + 0x39e2503]', '2afcf95 7420 je 0x2afcfb7', '2afcf97 4989f7 mov r15, rsi', '2afcf9a 4989d6 mov r14, rdx', '2afcf9d 4889d7 mov rdi, rdx', '2afcfa0 ff15da249e03 call qword ptr [rip + 0x39e24da]', '2afcfb7 b801000000 mov eax, 1', '2afd037 4889f7 mov rdi, rsi', '2afd03a 4889d3 mov rbx, rdx', '2afd03d e85eae0700 call 0x2b77ea0', '2afd042 48895c2420 mov qword ptr [rsp + 0x20], rbx', '2afd047 4889442428 mov qword ptr [rsp + 0x28], rax', '2afd04c 488d7c2420 lea rdi, [rsp + 0x20]', '2afd051 ff1541289e03 call qword ptr [rip + 0x39e2841]', "11287 {'empty': 2058, 'bounds': 8088, 'allocate': 1055, 'overflow': 86} mismatches 0", '2afd080 4157 push r15', '2afd082 4156 push r14', '2afd084 53 push rbx', '2afd085 4883ec40 sub rsp, 0x40', '2afd089 4889fb mov rbx, rdi', '2afd08c 488b06 mov rax, qword ptr [rsi]', '2afd08f 4885c0 test rax, rax', '2afd092 7415 je 0x2afd0a9', '2afd094 83f801 cmp eax, 1', '2afd097 7516 jne 0x2afd0af', '2afd099 488b4e10 mov rcx, qword ptr [rsi + 0x10]', '2afd09d 31c0 xor eax, eax', '2afd09f 482b4e18 sub rcx, qword ptr [rsi + 0x18]', '2afd0a3 480f43c1 cmovae rax, rcx', '2afd0a7 eb08 jmp 0x2afd0b1', '2afd0a9 488b4618 mov rax, qword ptr [rsi + 0x18]', '2afd0ad eb02 jmp 0x2afd0b1', '2afd0af 31c0 xor eax, eax', '2afd0b1 488b4e28 mov rcx, qword ptr [rsi + 0x28]', '2afd0b5 4839c1 cmp rcx, rax', '2afd0b8 480f42c1 cmovb rax, rcx', '2afd0bc 4839d0 cmp rax, rdx', '2afd0bf 0f82b2000000 jb 0x2afd177', '2afd0c5 4885d2 test rdx, rdx', '2afd0c8 790b jns 0x2afd0d5', '2afd0ca 31ff xor edi, edi', '2afd0cc 4889d6 mov rsi, rdx', '2afd0cf ff15c3239e03 call qword ptr [rip + 0x39e23c3]', '2afd0d5 7420 je 0x2afd0f7', '2afd0d7 4989f7 mov r15, rsi', '2afd0da 4989d6 mov r14, rdx', '2afd0dd 4889d7 mov rdi, rdx', '2afd0e0 ff159a239e03 call qword ptr [rip + 0x39e239a]', '2afd0f7 b801000000 mov eax, 1', '2afd177 4889f7 mov rdi, rsi', '2afd17a 4889d3 mov rbx, rdx', '2afd17d e81ead0700 call 0x2b77ea0', '2afd182 48895c2420 mov qword ptr [rsp + 0x20], rbx', '2afd187 4889442428 mov qword ptr [rsp + 0x28], rax', '2afd18c 488d7c2420 lea rdi, [rsp + 0x20]', '2afd191 ff1501279e03 call qword ptr [rip + 0x39e2701]', "11287 {'empty': 2058, 'bounds': 8088, 'allocate': 1055, 'overflow': 86} mismatches 0", 'corrupt copy 0x2afcf7f jb -> jbe', 'first difference (0, 0, 0, 0, 0) Rust empty static bounds 0 0', "11287 {'bounds': 10146, 'empty': 504, 'allocate': 603, 'overflow': 34} mismatches 2058"]

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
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
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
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
    print("corrupt copy 0x2afcf7f jb -> jbe")
    failures = compare(expression(decode(CALLERS[0], bad)), helper, rows, rust)
    assert failures == 2058  # one equality case per frozen vector


if __name__ == "__main__":
    main()
