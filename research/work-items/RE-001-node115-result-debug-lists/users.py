"""Bind the startup diagnostic's vector to its Result element table in node #115."""
import csv
import hashlib
import itertools
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, "tools")
from elf_index import sections


def check(value, why):
    if not value:
        raise ValueError(why)


def pinned(path, digest):
    data = Path(path).read_bytes()
    check(hashlib.sha256(data).hexdigest() == digest, path)
    return data


elf = pinned("artifacts/node/115/hl-node",
             "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
index = pinned("work/index/node-115-fde.tsv",
               "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447")
ends = {int(row["start_va"], 16): int(row["end_va"], 16)
        for row in csv.DictReader(index.decode().splitlines(), delimiter="\t")
        if row["section"] == ".text"}
sec = {s["name"]: s for s in sections(elf)}
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def read(section, va, size):
    s = sec[section]
    delta = va - s["address"]
    check(0 <= delta <= s["size"] - size, hex(va))
    off = delta + s["offset"]
    return elf[off:off + size]


SCAN, VECTOR, ENTRY, ROW = 0x595b1a0, 0x5b3e6e0, 0x167e150, 0x5a2e420
owners = (SCAN, VECTOR, ENTRY, ROW, 0x5accff0, 0x543dab0)
code = {}
for start in owners:
    body = read(".text", start, ends[start] - start)
    ins = list(decoder.disasm(body, start))
    check(sum(i.size for i in ins) == len(body), hex(start))
    code.update({i.address: i for i in ins})


def describe(i):
    # Display RIP-relative operands as the address of the slot, before dereference.
    text = i.op_str
    if "[rip " in text:
        check(not i.operands[-1].mem.index and text.endswith("]"), text)
        text = text.split("[rip ")[0] + f"[{i.address + i.size + i.disp:#x}]"
    return (i.mnemonic + " " + text).rstrip()


def compare(start, raw, expected):
    ins = list(decoder.disasm(bytes(raw), start))
    check(sum(i.size for i in ins) == len(raw), "decode")
    check([describe(i) for i in ins] == expected, hex(start))


def block(start, spec):
    expected = spec.strip().splitlines()
    pc = start
    for _ in expected:
        pc += code[pc].size
    raw = read(".text", start, pc - start)
    compare(start, raw, expected)
    print(hex(start), hex(pc), raw.hex())


def slot(va, dest):
    rel = sec[".rela.dyn"]
    data = read(".rela.dyn", rel["address"], rel["size"])
    records = [r for r in struct.iter_unpack("<QQq", data) if r[0] == va]
    check(records == [(va, 8, dest)], hex(va))
    print("RELATIVE", hex(va), hex(dest), struct.pack("<QQq", *records[0]).hex())


def literal(va, value):
    check(read(".rodata", va, len(value)) == value, hex(va))
    print("literal", hex(va), value.hex())


# Scan context and mapper. The remaining collector internals are outside this slice.
slot(0x64b6828, 0x9383d2)
check(read(".data.rel.ro", 0x64b6830, 8) == struct.pack("<Q", 12), "name length")
literal(0x9383d2, b"replica_cmds")
literal(0x439f32, b"\x15no end heights found \xc0\x00")
block(0x595b1d7, """
lea rax, [0x64b6828]
mov qword ptr [rsp + 0x18], rax
""")
block(0x5acd03f, """
mov r14, rdi
""")
block(0x5acd0d4, """
lea rsi, [rsp + 0x18]
mov rdi, rbx
call 0x543dab0
mov rax, qword ptr [rsp + 0x10]
mov qword ptr [r14 + 0x10], rax
movups xmm0, xmmword ptr [rsp]
movups xmmword ptr [r14], xmm0
""")
block(0x543db5c, """
dec qword ptr [rsp + 0x68]
mov rdi, r12
call 0x595b520
mov r13, rax
mov rbp, rdx
test r15, r15
je 0x543db20
mov rdi, r12
mov rsi, r15
xor edx, edx
call qword ptr [0x64df4a0]
jmp 0x543db20
""")
block(0x543db20, """
mov qword ptr [r14 - 8], r13
mov qword ptr [r14], rbp
inc rbx
add r14, 0x10
""")

# Follow the first zero tag away from the diagnostic. R14 still holds &Vec on exhaustion.
block(0x595b2b9, """
mov qword ptr [rsp + 0x98], 5
lea r14, [rsp + 8]
lea rsi, [rsp + 0x50]
mov rdi, r14
call 0x5accff0
mov r12, qword ptr [rsp + 0x10]
mov rax, qword ptr [rsp + 0x18]
mov rdx, rax
shl rdx, 4
lea rsi, [r12 + 0x18]
nop dword ptr [rax]
test rdx, rdx
je 0x595b324
add rdx, -0x10
lea rcx, [rsi + 0x10]
cmp byte ptr [rsi - 0x18], 0
mov rsi, rcx
jne 0x595b2f0
mov r14, qword ptr [rcx - 0x20]
test rdx, rdx
je 0x595b3da
shr rdx, 4
cmp rdx, 1
jne 0x595b367
xor esi, esi
jmp 0x595b3c3
mov qword ptr [rsp + 0x40], r14
lea rax, [0x5b3e6e0]
mov qword ptr [rsp + 0x48], rax
lea rdi, [0x439f32]
lea rsi, [rsp + 0x40]
call 0x5966e00
""")

# Pass the address of the current row pointer, then advance by one row.
block(0x5b3e6e0, """
push rbp
push r15
push r14
push r13
push r12
push rbx
sub rsp, 0x18
mov r14, rsi
mov r12, qword ptr [rdi + 8]
mov r13, qword ptr [rdi + 0x10]
mov rbx, qword ptr [rsi]
mov rax, qword ptr [rsi + 8]
mov r15, qword ptr [rax + 0x18]
lea rsi, [0x46eadc]
mov edx, 1
mov rdi, rbx
call r15
mov qword ptr [rsp], r14
mov byte ptr [rsp + 8], al
mov byte ptr [rsp + 9], 0
test r13, r13
je 0x5b3e784
shl r13, 4
lea rbx, [0x64a18f0]
mov r14, rsp
lea r15, [rsp + 0x10]
mov rbp, qword ptr [0x64dfa40]
nop word ptr cs:[rax + rax]
mov qword ptr [rsp + 0x10], r12
add r12, 0x10
mov rdi, r14
mov rsi, r15
mov rdx, rbx
call rbp
add r13, -0x10
jne 0x5b3e750
""")

# Both the compact and indented entry paths call slot three with that reference.
block(0x167e15f, """
mov rbx, rdi
mov al, 1
cmp byte ptr [rdi + 8], 0
jne 0x167e24b
mov r14, qword ptr [rbx]
test byte ptr [r14 + 0x12], 0x80
movzx eax, byte ptr [rbx + 9]
jne 0x167e1bf
test al, al
je 0x167e1b1
mov rdi, qword ptr [r14]
mov rcx, qword ptr [r14 + 8]
lea rax, [0x46e7bb]
mov r15, rdx
mov edx, 2
mov r12, rsi
mov rsi, rax
call qword ptr [rcx + 0x18]
mov rsi, r12
mov rdx, r15
mov ecx, eax
mov al, 1
test cl, cl
jne 0x167e24b
mov rdi, rsi
mov rsi, r14
call qword ptr [rdx + 0x18]
jmp 0x167e24b
test al, al
jne 0x167e1f0
mov rdi, qword ptr [r14]
mov rcx, qword ptr [r14 + 8]
lea rax, [0x46e7c7]
mov r15, rdx
mov edx, 1
mov r12, rsi
mov rsi, rax
call qword ptr [rcx + 0x18]
mov rsi, r12
mov rdx, r15
mov ecx, eax
mov al, 1
test cl, cl
jne 0x167e24b
""")
block(0x167e1f0, """
mov byte ptr [rbp - 0x21], 1
movups xmm0, xmmword ptr [r14]
movaps xmmword ptr [rbp - 0x60], xmm0
lea rax, [rbp - 0x21]
mov qword ptr [rbp - 0x50], rax
mov rax, qword ptr [r14 + 0x10]
mov qword ptr [rbp - 0x30], rax
lea rax, [rbp - 0x60]
mov qword ptr [rbp - 0x40], rax
lea rax, [0x64078f8]
mov qword ptr [rbp - 0x38], rax
lea rax, [rbp - 0x40]
mov rdi, rsi
mov rsi, rax
call qword ptr [rdx + 0x18]
""")

# The Result discriminant and labels selected by this entry.
block(0x5a2e420, """
push rbp
push r15
push r14
push r12
push rbx
sub rsp, 0x40
mov rbx, rsi
mov rcx, qword ptr [rdi]
lea rax, [rcx + 8]
cmp dword ptr [rcx], 1
jne 0x5a2e4a6
mov qword ptr [rsp + 8], rax
mov r14, qword ptr [rbx]
mov r15, qword ptr [rbx + 8]
mov r12, qword ptr [r15 + 0x18]
lea rsi, [0x93a179]
mov edx, 3
mov rdi, r14
""")
block(0x5a2e4a6, """
mov qword ptr [rsp + 8], rax
mov r14, qword ptr [rbx]
mov r15, qword ptr [rbx + 8]
mov r12, qword ptr [r15 + 0x18]
lea rsi, [0x93a177]
mov edx, 2
mov rdi, r14
""")
slot(0x64dfa40, ENTRY)
slot(0x64a1908, ROW)
check(read(".data.rel.ro", 0x64a18f0, 24) == struct.pack("<QQQ", 0, 8, 8), "table layout")
literal(0x93a179, b"Err")
literal(0x93a177, b"Ok")


def incoming(ops):
    # No branch into the middle of setup, the loop or the diagnostic argument.
    edges = set()
    for i in ops:
        if i.mnemonic.startswith("j"):
            target = int(i.op_str, 16)
            if 0x595b2b9 < target < 0x595b346:
                edges.add((i.address, target))
    check(edges == {(0x595b2f3, 0x595b324), (0x595b304, 0x595b2f0)}, "scan edges")


incoming([code[pc] for pc in code if SCAN <= pc < ends[SCAN]])

# Model the checked pointer arithmetic independently of the all-Err oracle.
def first_height(tags):
    remaining = len(tags) << code[0x595b2e4].operands[1].imm
    cursor = code[0x595b2e8].disp
    while remaining:
        remaining += code[0x595b2f5].operands[1].imm
        tag_at = cursor + code[0x595b2fd].disp
        cursor += code[0x595b2f9].disp
        if tags[tag_at // 16] == 0:
            return cursor + code[0x595b306].disp
    return None


diagnostics = []
for n in range(code[0x595b2b9].operands[1].imm + 1):
    for tags in itertools.product((0, 1), repeat=n):
        found = first_height(tags)
        check(found == (16 * tags.index(0) + 8 if 0 in tags else None), tags)
        if found is None:
            diagnostics.append(n)
check(diagnostics == list(range(6)), "diagnostic counts")
print("63 patterns, 6 diagnostics, row counts", *diagnostics)

# Flip one low bit in each critical instruction's final byte, after pinning the ELF.
for pc in (0x595b2fd, 0x595b304, 0x595b329, 0x5b3e72c, 0x5b3e755, 0x5b3e75f,
           0x167e1b7, 0x167e229, 0x5a2e436):
    i = code[pc]
    changed = bytearray(i.bytes)
    changed[-1] ^= 1
    try:
        compare(pc, changed, [describe(i)])
    except ValueError:
        print("rejected", hex(pc), changed.hex())
    else:
        raise ValueError(hex(pc))
