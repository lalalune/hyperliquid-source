# SPDX-License-Identifier: MIT
"""Static CFG and argument proof for one iteration of the #115 reconciliation loop."""
import hashlib
from pathlib import Path
import struct
from itertools import product
from collections import Counter

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Assertions required")

HERE = Path(__file__).resolve().parent
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(TARGET.read_bytes()).hexdigest() == SHA
elf = ELFFile(TARGET.open("rb"))
assert elf["e_machine"] == "EM_X86_64"
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
print("node115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
BASE, LEV, SIZE = 0x4473d10, 0x44831a0, 0x4483500


def read(va, n):
    elf.stream.seek(next(elf.address_offsets(va, n)))
    return elf.stream.read(n)


def decode(start, body):
    result = {i.address: i for i in cs.disasm(body, start)}
    assert sum(i.size for i in result.values()) == len(body)
    return result


def frame(offset, start, end, packet=None):
    eh = elf.get_section_by_name(".eh_frame")
    length, back, disp, size = struct.unpack("<IIiI", read(offset, 16))
    assert eh["sh_addr"] <= offset < offset + length + 4 <= eh["sh_addr"] + eh["sh_size"]
    cie = offset + 4 - back
    assert eh["sh_addr"] <= cie < offset and read(cie+4, 4) == bytes(4)
    assert (offset + 8 + disp, size) == (start, end-start)
    body = read(start, size)
    print(f"FDE {offset:#x} [{start:#x},{end:#x}) {size} B", hashlib.sha256(body).hexdigest())
    if packet:
        obj = (HERE.parent / packet / "bodies.bin").read_bytes()
        assert len(obj) == size
        diff = [j for j, (a, b) in enumerate(zip(obj, body)) if a != b]
        print("raw object differences", len(diff), "offsets", *diff)
    return body


caller = frame(0x12a5080, BASE, 0x44770e5)
lev = decode(LEV, frame(0xebc8ac, LEV, 0x44834f3, "RE-007-node115-risk-leverage-update"))
size = decode(SIZE, frame(0xebc8f8, SIZE, 0x4483860, "RE-004-aggregate-update-115"))
refs = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
        if k == 8 and a == 0x64e4ea8}
assert refs == {0x64e4ea8: 0x4524e40}


def block(code, pc, expected):
    for line in expected.splitlines():
        i = code[pc]
        assert i.mnemonic + " " + i.op_str == line, (hex(pc), line, i.op_str)
        pc += i.size
    return pc


block(lev, 0x44831ae, "mov ebp, ecx")
for pc in (0x44831eb, 0x4483240):
    block(lev, pc, "mov r14d, dword ptr [r12 + 0x30]\ncmp r14d, ebp")
for pc in (0x44832dc, 0x44832ef, 0x4483387):
    block(lev, pc, "mov dword ptr [r12 + 0x30], ebp")
block(size, 0x448350e, "mov r14, rcx")
block(size, 0x448354b, "mov rax, qword ptr [rbp + 0x28]\ncmp rax, r14")
block(size, 0x4483692, "mov qword ptr [rbp + 0x28], r14")
for code in (lev, size):
    helpers = [i.op_str for i in code.values() if i.mnemonic == "call" and i.op_str.startswith("0x")]
    assert helpers == ["0x4717860", "0x47172c0", "0x3ed2d10"]
    print("direct helpers", *helpers)

# Validate the two arithmetic prefixes separately. Treat overflow as a
# symbolic input and cut the exceptional absolute-value exit at 0x44766b5.
LOOKUP = """lea rdi, [rsp + 0x1b0]
mov rsi, qword ptr [rsp + 0x38]
mov rdx, qword ptr [rsp + 0x20]
call 0x3ccaf90
lea rdi, [rsp + 0x1b0]
call 0x3f15db0
mov r14, rax"""
ARGS = """mov eax, dword ptr [rsp + 0x330]
mov dword ptr [rsp + 0x1c0], eax
movaps xmm0, xmmword ptr [rsp + 0x320]
movaps xmmword ptr [rsp + 0x1b0], xmm0
mov rdi, qword ptr [rsp + 0x48]
lea rsi, [rsp + 0x1b0]
mov rdx, qword ptr [rsp + 0x20]"""


def prefixes(c):
    assert block(c, 0x4476388, LOOKUP + """
mov rax, qword ptr [rbx + 0x10]
mov rbp, rax
neg rbp
cmovs rbp, rax
test rbp, rbp
js 0x44766b5
mov r15, qword ptr [r14]
mov rax, r15
sub rax, rbp""") == 0x44763cf
    assert block(c, 0x44763e1, LOOKUP + """
mov rax, qword ptr [r12 + 0x10]
mov r15, rax
neg r15
cmovs r15, rax
test r15, r15
js 0x44766b5
mov r13, qword ptr [r14]
mov rbp, r13
add rbp, r15""") == 0x4476429
    for pc in (0x44764c0, 0x44764f9):
        i = c[pc]
        assert i.mnemonic == "call" and i.op_str.startswith("qword ptr [rip + ")
        assert refs[pc+i.size+struct.unpack("<i", i.bytes[-4:])[0]] == 0x4524e40
    assert block(c, 0x44764b7, """xor edi, edi
lea rsi, [rip + 0x2015548]""") == 0x44764c0
    assert block(c, 0x44764c6, """xor eax, eax
cmp r15, rbp
setns al
movabs rcx, 0x7fffffffffffffff
add rax, rcx
sub r15, rbp
cmovo r15, rax
mov qword ptr [r14], r15""") == 0x44764e5
    assert block(c, 0x44764f0, """xor edi, edi
lea rsi, [rip + 0x20154df]""") == 0x44764f9
    assert block(c, 0x44764ff, """sar rbp, 0x3f
movabs rax, 0x8000000000000000
xor rbp, rax
add r13, r15
cmovno rbp, r13
mov qword ptr [r14], rbp""") == 0x447651a
    assert block(c, 0x44763d5, "mov qword ptr [r14], rax") == 0x44763d8
    assert block(c, 0x447642f, "mov qword ptr [r14], rbp") == 0x4476432
    assert block(c, 0x4476441, ARGS) == 0x4476471
    assert block(c, 0x4476150, ARGS) == 0x4476180
    block(c, 0x4476185, """lea rdi, [rsp + 0x1b0]
lea rsi, [rsp + 0x50]
call 0x390d330
mov rax, qword ptr [rsp + 0x1b0]
test rax, rax
je 0x4476530
mov rcx, qword ptr [rsp + 0x1c0]
mov rax, qword ptr [rax + rcx*8 + 8]
mov qword ptr [rsp + 0x20], rax
mov qword ptr [rsp + 0x228], rax""")


def lookup_paths(c):
    # Enumerate direct paths after iterator success up to the old-row test.
    # Calls are opaque fallthroughs. Record only which lookup was selected.
    todo = [(0x44761a8, (), set())]
    paths = Counter()
    while todo:
        pc, helpers, visited = todo.pop()
        assert 0x44761a8 <= pc <= 0x4476383 and pc not in visited
        if pc in (0x447635a, 0x4476370, 0x4476383):
            assert len(helpers) <= 2
            paths[pc] += 1
            continue
        ins = c[pc]
        if ins.mnemonic == "call":
            assert ins.op_str in ("0x35be560", "0x455cb20")
            helpers += (ins.op_str,)
        if ins.mnemonic.startswith("j"):
            todo.append((int(ins.op_str, 16), helpers, visited | {pc}))
        else:
            assert ins.mnemonic not in ("ret", "ud2")
        if ins.mnemonic != "jmp":
            todo.append((pc + ins.size, helpers, visited | {pc}))
    assert set(paths) == {0x447635a, 0x4476370, 0x4476383}
    block(c, 0x4476380, "xor r12d, r12d")
    block(c, 0x4476211, """mov rbx, qword ptr [rsp + 0x1c8]
shl rbx, 6
add rbx, qword ptr [rsp + 0x1b8]""")
    block(c, 0x44762f3, """mov r12, qword ptr [rsp + 0x1c8]
shl r12, 6
add r12, qword ptr [rsp + 0x1b8]""")
    for pc, reg in ((0x4476277, "rbx"), (0x447634e, "r12")):
        block(c, pc, f"""lea rcx, [rdx + rdx*8]
lea {reg}, [rax + rcx*8]
add {reg}, 8""")
    return [(hex(k), v) for k, v in sorted(paths.items())]


def trace(c, pc, old, new, debit_overflow, credit_overflow, seen):
    # Abstract facts only. Each present row supplies (leverage, signed size).
    calls = []
    left = right = equal = None
    for _ in range(48):
        seen.add(pc)
        if pc == 0x4476185:
            return calls
        # Straight-line blocks already validated by prefixes().
        if pc in (0x4476388, 0x44763e1, 0x44764b7, 0x44764f0):
            pc = {0x4476388: 0x44763cf, 0x44763e1: 0x4476429,
                  0x44764b7: 0x44764e5, 0x44764f0: 0x447651a}[pc]
            left = right = equal = None
            continue
        if pc in (0x4476441, 0x4476150):
            pc = 0x4476471 if pc == 0x4476441 else 0x4476180
            continue
        i = c[pc]
        op = i.mnemonic + " " + i.op_str
        nxt = pc + i.size
        if i.mnemonic in ("je", "jne", "jmp", "jo"):
            if i.mnemonic == "jo":
                take = {0x44763cf: debit_overflow, 0x4476429: credit_overflow}[pc]
            elif i.mnemonic == "jmp":
                take = True
            else:
                assert equal is not None
                take = equal == (i.mnemonic == "je")
            if take:
                nxt = int(i.op_str, 16)
            equal = None
        elif op == "test rbx, rbx":
            equal = old is None
        elif op == "test r12, r12":
            equal = new is None
        elif op == "mov ecx, dword ptr [r12 + 4]":
            assert new
            right = new[0]
        elif op == "cmp dword ptr [rbx + 4], ecx":
            assert old and right is not None
            equal = old[0] == right
        elif op == "mov rax, qword ptr [rbx + 0x10]":
            assert old
            left = old[1]
        elif op == "mov rcx, qword ptr [r12 + 0x10]":
            assert new
            right = new[1]
        elif op == "xor eax, eax":
            left = 0
        elif op == "xor ecx, ecx":
            right = 0
        elif op == "cmp rax, rcx":
            assert left is not None and right is not None
            equal = left == right
        elif i.mnemonic == "call":
            calls.append((int(i.op_str, 16), right))
            left = right = equal = None
        elif pc not in (0x44763d5, 0x447642f):
            raise AssertionError((hex(pc), op))
        pc = nxt
    raise AssertionError("no loop rejoin")


def verify(body):
    c = decode(BASE, body)
    prefixes(c)
    edges = [(pc, int(i.op_str, 16)) for pc, i in c.items()
             if i.mnemonic == "call" and i.op_str in (hex(LEV), hex(SIZE))]
    assert edges == [(0x4476180, SIZE), (0x4476471, LEV)]
    rows = [None, *product((1, 257), (0, 5, -5, 2**32+5))]
    paths = lookup_paths(c)
    counts, seen = Counter(), set()
    for old, new in product(rows, repeat=2):
        expected = []
        if new and (not old or new[0] != old[0]):
            expected.append((LEV, new[0]))
        if (new or (0, 0))[1] != (old or (0, 0))[1]:
            expected.append((SIZE, new[1] if new else 0))
        for sub, add in product((False, True), repeat=2):
            if (sub and not old) or (add and not new):
                continue
            calls = trace(c, 0x4476370, old, new, sub, add, seen)
            alternate = 0x447635a if new else 0x4476383
            assert calls == expected, (old, new, sub, add, calls, expected)
            assert trace(c, alternate, old, new, sub, add, seen) == calls
            counts["".join("L" if a == LEV else "S" for a, _ in calls) or "-"] += 1
    assert {0x44764b7, 0x44764f0, 0x447643c, 0x44764a7, 0x4476484} <= seen
    return sorted(counts.items()), c, paths


counts, code, paths = verify(caller)
print("syntactic lookup paths by dispatch entry", paths)
print("abstract dispatch cases (includes forced overflow edges)", counts)
for a in (0x4476180, 0x44761b5, 0x44763db, 0x4476429, 0x4476432, 0x447643f,
          0x4476471, 0x447648c, 0x44764ac, 0x44764f9, 0x447651a, 0x4476522):
    i = code[a]
    print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str)
# Mutate private input copies after authentication. Re-decode the entire FDE.
for name, address, delta in (("invert-equal-leverage", 0x447643f, 0),
                             ("wrong-asset-slot", 0x447646c, 4),
                             ("overflow-field", 0x447651a, 4),
                             ("invert-size-equality", 0x447648c, 1)):
    bad = bytearray(caller)
    j = address - BASE + delta
    bad[j] ^= 1
    try:
        verify(bytes(bad))
    except AssertionError as error:
        print("rejected", name, hex(BASE+j), str(error)[:110])
    else:
        raise AssertionError(name)
