"""Run at repository root. Decode static ELF bytes and test only local Rust."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

if not __debug__:
    sys.exit("assertions required")

node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
stream = node.open("rb")
elf = ELFFile(stream)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    stream.seek(next(elf.address_offsets(va, size)))
    data = stream.read(size)
    assert len(data) == size
    return data


starts = {0x2f00c30, 0x2efecb0, 0x2f16a00, 0x2ec5b60, 0x2f16b80,
          0x2f16d90, 0x2ebfd30, 0x2edf980, 0x44a61d0, 0x2ebb1b0}
code = {}
eh = elf.get_section_by_name(".eh_frame")
with open("work/index/node-115-fde.tsv") as index:
    next(index)
    for line in index:
        fields = line.split()
        start = int(fields[0], 16)
        if start not in starts:
            continue
        end, addr = int(fields[1], 16), int(fields[4], 16)
        assert eh["sh_addr"] <= addr < eh["sh_addr"] + eh["sh_size"]
        delta, length = struct.unpack("<iI", read(addr + 8, 8))
        assert (addr + 8 + delta, length) == (start, end - start)
        body = list(md.disasm(read(start, length), start))
        assert sum(i.size for i in body) == length
        boundaries = {i.address for i in body}
        for i in body:
            if i.mnemonic.startswith("j") and i.op_str.startswith("0x"):
                dst = i.operands[0].imm
                if start <= dst < end:
                    assert dst in boundaries
            code[i.address] = i
        print(f"FDE {addr:x} {start:x}..{end:x} {length}")
assert starts <= code.keys()


def check(va, expected):
    i = code[va]
    line = i.mnemonic + " " + i.op_str
    assert line == expected, (hex(va), line, expected)
    print(f"{va:x} {i.bytes.hex()} {line}")
    return va + i.size


def rip(va, name):
    i = code[va]
    op = i.operands[-1]
    assert op.mem.base == cs.x86.X86_REG_RIP and i.mnemonic == name
    check(va, name + " " + i.op_str)
    return va + i.size + op.mem.disp


def literal(va, size_va, key):
    ptr = rip(va, "lea")
    assert code[va].op_str.startswith("rsi,")
    check(size_va, "mov edx, " + (str(len(key)) if len(key) < 10 else hex(len(key))))
    assert read(ptr, len(key)) == key
    print(hex(ptr), key)


table = rip(0x2f00c52, "lea")
assert table == 0x642598
check(0x2f00c59, "movsxd rcx, dword ptr [rax + rcx*4]")
check(0x2f00c5d, "add rcx, rax")
check(0x2f00c60, "jmp rcx")
assert table + struct.unpack("<i", read(table + 24, 4))[0] == 0x2f0123b
for site, dest in [(0x2f01249, 0x2efecb0), (0x2efed05, 0x2f16a00),
                   (0x2f16a6d, 0x2ec5b60), (0x2ec5c3c, 0x2f16b80),
                   (0x2ec5c86, 0x2f16b80)]:
    check(site, f"call {dest:#x}")
literal(0x2f16a59, 0x2f16a65, b"outcomes")
check(0x2ec5c52, "add r14, 0xa0")
sign = 1 << 63


def predicate(at, spec):
    at = check(at, "movabs r15, 0x8000000000000000")
    if spec:
        at = check(at, "mov r13, qword ptr [rdi + 0x78]")
    offset = 0x98 if spec else 0x48
    at = check(at, f"mov r12, qword ptr [rdi + {offset:#x}]")
    for op in ["mov rax, r12", "or rax, r15", "test r12, r12",
               "not r12", "cmovns r12, rax"]:
        at = check(at, op)


predicate(0x2f16a10, False)
check(check(0x2f16acf, "cmp r12, r15"), "je 0x2f16afd")
check(0x2f16adb, "add rbx, 0x48")
literal(0x2f16adf, 0x2f16aeb, b"feeScale")
check(0x2f16af3, "call 0x2ebfd30")
for d in [0, 0x210]:
    predicate(0x2f16b91 + d, True)
    check(check(0x2f16caf + d, "cmp r13, r15"), f"je {0x2f16cd7+d:#x}")
    check(0x2f16cba + d, "lea rcx, [rbx + 0x78]")
    literal(0x2f16cbe + d, 0x2f16cc8 + d, b"venue")
    check(0x2f16ccd + d, "call 0x2ebb1b0")
    check(check(0x2f16cd7 + d, "cmp r12, r15"), f"je {0x2f16d05+d:#x}")
    check(0x2f16ce2 + d, "add rbx, 0x98")
    literal(0x2f16ce9 + d, 0x2f16cf3 + d, b"deployerFeeScale")
    check(0x2f16cfb + d, "call 0x2ebfd30")

check(0x2ebfd44, "mov rbx, rcx")
check(0x2ebfdd6, "mov rdi, rbx")
check(0x2ebfdea, "jmp 0x2edf980")
check(0x2edf98c, "movsd xmm0, qword ptr [rdi]")
slot = rip(0x2edf995, "call")
rela = elf.get_section_by_name(".rela.dyn")
assert (slot, 8, 0x44a61d0) in struct.iter_unpack("<QQq", rela.data())
template = rip(0x44a61f6, "lea")
assert read(template, 8).hex() == "c5200000700a0000"
print(f"RELATIVE {slot:x} -> 44a61d0 template {template:x} c5200000700a0000")
for va in [0x2edf9b5, 0x2edf9db]:
    check(va, "mov byte ptr [rax + rsi], 0x22")

# Change JE to JNE on a copy, retaining the real displacement and destination.
va = 0x2f16ad2
original = code[va]
assert original.bytes[0] == 0x74
code[va] = next(md.disasm(bytes([0x75, original.bytes[1]]), va))
try:
    check(va, "je 0x2f16afd")
except AssertionError as error:
    print("rejected mutated branch", error)
else:
    raise AssertionError("corrupt branch accepted")
code[va] = original


def shown(word):
    # TEST sets SF, NOT preserves it, CMOVNS chooses the OR result.
    mapped = word ^ ((1 << 64) - 1) if word & sign else word | sign
    return mapped != sign


cmd = ["cargo", "+1.95.0", "test", "-j2", "--offline", "--locked",
       "--manifest-path", "src/info-api/Cargo.toml", "--test", "outcome_fees",
       "--", "--nocapture"]
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
print(" ".join(cmd))
lines = subprocess.check_output(cmd, text=True).splitlines()
cases = [s for s in lines if s.startswith("case ")]
assert len(cases) == 5
for line, venue in zip(cases, [None, "", "hl", None, None]):
    print(line)
    _, outer, inner, raw = line.split(" ", 3)
    data = json.loads(raw, object_pairs_hook=_strict_object_pairs_269_0204)
    row = data["outcomes"][0]
    assert ("feeScale" in data) == shown(int(outer, 16))
    assert ("deployerFeeScale" in row) == shown(int(inner, 16))
    assert ("venue" in row) == (venue is not None)
    assert row.get("venue") == venue
print("PASS 5 Rust cases, 15 presence comparisons")
