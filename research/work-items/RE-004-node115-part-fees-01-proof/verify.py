# SPDX-License-Identifier: MIT
"""Static #115 branch checks and independent Rust comparison, from repo root."""
import hashlib
import io
import itertools
import platform
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
src = Path("src/node115-fee-point-classifier")
out = Path("work/fees-proof")
out.mkdir(exist_ok=True)
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #3913 Linux x86-64 #115", digest)
print("Python", platform.python_version(), "Capstone", cs.__version__, "pyelftools", elftools.__version__)
for path in [src / name for name in ("lib.rs", "selection.rs", "tests/selection.rs")]:
    print(hashlib.sha256(path.read_bytes()).hexdigest(), path)
stream = target.open("rb")
elf = ELFFile(stream)
eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                       elf.get_dwarf_info().structs, for_eh_frame=True)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
rows = {}
for va, end, record in [(0x3876290, 0x3876b72, 0x1214820),
                        (0x3ebfdb0, 0x3ec0251, 0xe6d294),
                        (0x4524e40, 0x4524fb1, 0x12aa518)]:
    fde = frames._parse_entry_at(record - eh["sh_addr"])
    assert fde["initial_location"] == va and fde["address_range"] == end - va
    stream.seek(next(elf.address_offsets(va, end - va)))
    body = list(decoder.disasm(stream.read(end - va), va))
    assert sum(i.size for i in body) == end - va
    starts = {i.address for i in body}
    jumps = [i for i in body if i.mnemonic.startswith("j")]
    assert all(int(i.op_str, 16) in starts for i in jumps)
    print("FDE", hex(record), hex(va), hex(end), len(body), "rows", len(jumps), "internal jumps")
    rows.update((i.address, i) for i in body)


def check(addr, expected):
    i = rows[addr]
    actual = i.mnemonic + " " + i.op_str
    assert actual == expected, (hex(addr), actual, expected)
    print(f"{addr:x} {i.bytes.hex()} {actual}")


for addr, insn in {
    0x3ebfe4d: "cmove rsi, qword ptr [r15 + 0x28]",
    0x3ebfebe: "mov qword ptr [rsp + 0xc0], rbp",
    0x3ebfec6: "mov qword ptr [rsp + 0xc8], rsi",
    0x3ebfece: "mov byte ptr [rsp + 0xd0], r13b",
    0x3ebfef2: "lea rsi, [rsp + 0x98]",
    0x3ebfefa: "call 0x3876290",
    0x3876402: "js 0x3876461", 0x3876514: "xor r10d, r10d",
    0x387656a: "js 0x3876821", 0x38768dc: "mov r10d, 1",
    0x3876696: "js 0x38766fd", 0x38767ac: "xor r10d, r10d",
    0x38766c2: "jae 0x3876912", 0x38769c1: "mov r10d, 1",
    0x38766f5: "movups xmmword ptr [rbx], xmm0", 0x38766f8: "jmp 0x3876b26",
    0x38769e7: "mov rcx, qword ptr [r14]",
    0x3876a03: "mov r12, qword ptr [r14 + 0x28]",
    0x3876a07: "mov r13, qword ptr [r14 + 0x30]",
    0x3876a0b: "movzx ebp, byte ptr [r14 + 0x38]",
    0x3876aaf: "mov qword ptr [rbx], r10",
    0x3876ae6: "mov qword ptr [rbx], rcx",
}.items():
    check(addr, insn)


def block(pc, stop, sequence):
    for insn in sequence.split("|"):
        check(pc, insn)
        pc += rows[pc].size
    assert pc == stop


block(0x3876a20, 0x3876a6c,
      "cmp rcx, 2|sete al|or al, bpl|test al, 1|mov r14, qword ptr [rsp + 8]|je 0x3876ae6|"
      "mov rax, qword ptr [r12]|nop dword ptr [rax + rax]|xor edx, edx|xor r8d, r8d|"
      "cmp r13, rax|seta dl|setb r8b|test bpl, 1|cmovne r8d, edx|cmp r8b, 1|jne 0x3876a67|"
      "lock cmpxchg qword ptr [r12], r13|jne 0x3876a40|jmp 0x3876a6c|cmp rax, r13|jne 0x3876ae6")
block(0x3ebff44, 0x3ebff6f,
      "cmp rax, 2|sete dil|or dil, dl|test dil, 1|je 0x3ebff83|mov rdi, qword ptr [rsp + 0x90]|"
      "mov r8, qword ptr [rbp]|cmp dl, 1|je 0x3ebfe70|cmp r8, rsi|jb 0x3ebff83")
block(0x3ebfe70, 0x3ebfe7c, "mov r13b, 1|cmp r8, rsi|ja 0x3ebff83")

# Truth table from x86 unsigned subtraction flags. No target instructions run.
bounds = [0, 1, 2**63 - 1, 2**63, 2**64 - 1]
tags = [0, 1, 0, 1, 2]


def predicate(op, left, right):
    if not (0 <= left < 2**64 and 0 <= right < 2**64):
        raise ValueError("predicate operands must be u64")
    carry, zero = left - right < 0, left == right
    return {"seta": not (carry or zero), "setb": carry, "jne": not zero,
            "je": zero, "ja": not (carry or zero), "jb": carry}[op]


def table(equal_branch):
    for mode, old, new, r13, rax in itertools.product(range(2), range(5), range(5), bounds, bounds):
        local = old
        if tags[new] != 2 and ((tags[old] == 2) | mode):
            op = rows[0x3876a48 if mode else 0x3876a4b].mnemonic
            if predicate(op, r13, rax):  # uncontended CAS success
                rax, local = r13, new
            elif not predicate(equal_branch, rax, r13):
                local = new
        op = rows[0x3ebfe76 if mode else 0x3ebff6d].mnemonic
        stops = [int(not ((tags[local] == 2) | mode) or predicate(op, fresh, r13))
                 for fresh in bounds]
        yield f"{local} {rax} {stops}"


rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
lib = out / "libnode115_fee_point_classifier.rlib"
exe = out / "probe"
flags = ["--edition=2024", "-O"]
subprocess.run(rust + flags + ["--crate-type=rlib", "--crate-name=node115_fee_point_classifier",
                               src / "lib.rs", "-o", lib], check=True)
subprocess.run(rust + flags + [packet / "probe.rs", "--extern",
                               f"node115_fee_point_classifier={lib}", "-o", exe], check=True)
got = subprocess.check_output([exe], text=True).splitlines()
expected = list(table(rows[0x3876a6a].mnemonic))
assert len(got) == len(expected) == 1250
for index, (a, b) in enumerate(zip(got, expected)):
    assert a == b, (index, a, b)
print("1250 selection + bound comparisons, 6250 fresh stop comparisons, 0 mismatches")
branch = rows[0x3876a6a]
bad = bytearray(branch.bytes)
bad[0] ^= 1
mutant, = decoder.disasm(bad, branch.address)
assert mutant.mnemonic == "je" and mutant.op_str == branch.op_str
errors = sum(a != b for a, b in zip(got, table(mutant.mnemonic)))
assert errors > 0
print("corrupt branch", hex(branch.address), bad.hex(), mutant.mnemonic, errors, "mismatches")
