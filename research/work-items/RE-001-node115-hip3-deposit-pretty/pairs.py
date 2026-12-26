"""Check the three HIP-3 deposit projections on node #115 without execution."""
import csv
from collections import Counter
import struct
import hashlib
from pathlib import Path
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


JSON, BORROW, OWN = 0x504df00, 0x5297a60, 0x52cce80
ROOTS = (0x5360b00, JSON, BORROW, OWN, 0x5310810, 0x4e1c140, 0x4dfe400,
         0x531fe80, 0x5320910, 0x5321b60, 0x5320130)
code = {}
for start in ROOTS:
    body = read(".text", start, ends[start] - start)
    ins = list(decoder.disasm(body, start))
    check(sum(i.size for i in ins) == len(body), hex(start))
    code.update({i.address: i for i in ins})


def decoded(i):
    text = i.op_str
    if "[rip " in text:
        text = text.split("[rip ")[0] + f"[{i.address + i.size + i.disp:#x}]"
    return (i.mnemonic + " " + text).rstrip()


def verify(va, raw, expected):
    ins = list(decoder.disasm(bytes(raw), va))
    check(sum(i.size for i in ins) == len(raw), "decode")
    check([decoded(i) for i in ins] == list(expected), hex(va))


def block(va, *expected):
    end = va
    for _ in expected:
        end += code[end].size
    raw = read(".text", va, end - va)
    verify(va, raw, expected)
    print(hex(va), hex(end), raw.hex())


# Pretty JSON. Inspect the complete call set as well as the two projected fields.
check(read(".rodata", 0x924e2c, 15) == b"user_to_deposit", "name")
block(0x5360b54, "lea rsi, [0x924e2c]", "mov rdi, rsp", "mov edx, 0xf", "call 0x510d230")
block(0x5360ba0, "mov rdi, r15", "mov rsi, rbx", "call 0x504df00")
calls = Counter(decoded(i) for pc, i in code.items() if JSON <= pc < ends[JSON] and i.mnemonic == "call")
check(calls == {"call 0x5963a10": 17, "call rbx": 6, "call 0x4e1c140": 1, "call 0x4dfe400": 1,
                "call qword ptr [0x64df848]": 1, "call qword ptr [0x64df520]": 1}, "collector calls")
print("calls", sorted(calls.items()))
block(0x504df1c, "mov rax, qword ptr [rsi + 8]", "mov qword ptr [rsp + 0x10], rax",
      "mov r15, qword ptr [rsi + 0x10]")
block(0x504df49, "mov byte ptr [rax + rsi], 0x5b", "inc rsi", "mov qword ptr [r14 + 0x10], rsi",
      "test r15, r15", "je 0x504e442", "lea rax, [r15 + r15*4]", "mov rcx, qword ptr [rsp + 0x10]",
      "lea rax, [rcx + rax*8]", "mov qword ptr [rsp + 0x20], rax", "mov al, 1",
      "mov rbx, qword ptr [0x64df508]", "mov qword ptr [rsp + 8], rdi")
block(0x504e08b, "mov byte ptr [rax + rbp], 0x5b", "inc rbp", "mov qword ptr [r13 + 0x10], rbp",
      "cmp qword ptr [r13], rbp", "je 0x504e342", "mov rax, qword ptr [rsp + 0x10]",
      "lea rcx, [rax + 0x28]", "mov qword ptr [rsp + 0x18], rcx", "add rax, 0x10",
      "mov qword ptr [rsp + 0x28], rax")
block(0x504e120, "xorps xmm0, xmm0", "movups xmmword ptr [rsp + 0x4a], xmm0",
      "movaps xmmword ptr [rsp + 0x40], xmm0", "movaps xmmword ptr [rsp + 0x30], xmm0",
      "mov esi, 0x2a", "mov ecx, 0x14", "lea rdi, [rsp + 0x30]", "mov rdx, qword ptr [rsp + 0x28]",
      "mov r14, qword ptr [rsp + 8]", "mov r8, r14", "call 0x4e1c140", "test rax, rax", "jne 0x504e516")
block(0x4e1c145, "mov rbx, r8", "test rcx, rcx", "je 0x4e1c1a0", "xor r8d, r8d",
      "call qword ptr [0x64e4d08]")
block(0x4e1c16a, "mov byte ptr [rcx + rsi], 0x22")
block(0x4e1c18d, "mov byte ptr [rax + rsi], 0x22")
block(0x504e17c, "mov word ptr [rax + r12], 0xa2c")
block(0x504e1f0, "mov rax, qword ptr [rsp + 0x10]", "mov rdi, qword ptr [rax + 8]",
      "mov r13, qword ptr [rsp + 8]", "mov r14, qword ptr [r13]", "lea rsi, [rsp + 0x30]",
      "call 0x4dfe400", "mov r15, rdx", "mov rcx, qword ptr [r14]", "mov r12, qword ptr [r14 + 0x10]",
      "sub rcx, r12", "cmp rdx, rcx", "ja 0x504e38a", "test r15, r15", "je 0x504e236",
      "mov rdi, qword ptr [r14 + 8]", "add rdi, r12", "mov rsi, rax", "mov rdx, r15", "call rbx")
block(0x504e38a, "mov ecx, 1", "mov r8d, 1", "mov rdi, r14", "mov rsi, r12", "mov rdx, r15",
      "mov r12, rax", "call 0x5963a10", "mov rax, r12", "mov r12, qword ptr [r14 + 0x10]",
      "jmp 0x504e227")
block(0x4dfe422, "lea r9, [0x91721d]")
check(read(".rodata", 0x91721d, 200) == b"".join(f"{i:02}".encode() for i in range(100)), "digits")
block(0x4dfe518, "mov edx, 0x14", "sub rdx, rax", "add rsi, rax", "mov rax, rsi", "pop rbx", "ret")
block(0x504e2e9, "mov rdi, qword ptr [rsp + 8]", "mov rcx, qword ptr [rsp + 0x18]",
      "mov rax, qword ptr [r15 + 8]", "mov byte ptr [rax + r12], 0x5d", "inc r12",
      "mov qword ptr [r15 + 0x10], r12", "mov byte ptr [rdi + 0x20], 1", "xor eax, eax",
      "mov qword ptr [rsp + 0x10], rcx", "cmp rcx, qword ptr [rsp + 0x20]", "jne 0x504df80")

# Borrowed MessagePack has both an inline and an outlined pair.
block(0x5297a79, "mov r14, qword ptr [rdx + 8]", "mov r15, qword ptr [rdx + 0x10]")
block(0x5297b31, "shl r15, 3", "lea r12, [r15 + r15*4]", "movabs rax, 0x8000000000000000",
      "add r14, 8", "add rax, 4", "mov qword ptr [rsp], rax", "jmp 0x5297b91")
block(0x5297b83, "add r14, 0x28", "add r12, -0x28", "je 0x5297d69", "lea r13, [r14 + 8]",
      "movabs rax, 0x8000000000000000", "cmp qword ptr [rsp + 0x78], rax", "jne 0x5297bc0")
block(0x5297bc0, "lea rdi, [rsp + 8]", "mov rsi, r13", "mov rdx, r14", "lea rcx, [rsp + 0x78]",
      "call 0x5310810")
block(0x5297bf9, "add r14, 0x28", "add r12, -0x28", "jne 0x5297b91")
block(0x5297c71, "mov rdx, r13", "call 0x531fe80", "mov rax, qword ptr [rsp]",
      "cmp qword ptr [rsp + 8], rax", "jne 0x5297cc0", "lea rdi, [rsp + 8]",
      "lea rsi, [rsp + 0x40]", "mov rdx, r14", "call 0x5321b60")

# All three owned calls pass the same two addresses.
block(0x52cce97, "mov r14, qword ptr [rdx + 8]", "mov r13, qword ptr [rdx + 0x10]")
block(0x52ccf47, "shl r13, 3", "lea rbx, [r13*4]", "add rbx, r13",
      "movabs rax, 0x8000000000000000", "add r14, 8", "test rbp, rbp", "jne 0x52cd022")
block(0x52ccf80, "lea rsi, [r14 + 8]", "mov rdi, r13", "mov rdx, r14", "mov rcx, r12",
      "call 0x5310810", "mov rax, qword ptr [rsp + 0x70]", "cmp rax, rbp", "jne 0x52cd0fa",
      "add r14, 0x28", "add rbx, -0x28", "jne 0x52ccf80")
block(0x52cd034, "lea rsi, [r14 + 8]", "cmp r15, rax", "jne 0x52cd070", "nop dword ptr [rax]",
      "mov rcx, qword ptr [rsp + 0x38]", "mov rdi, rbp", "mov rdx, r14", "call 0x5310810")
block(0x52cd070, "lea rdi, [rsp + 0x40]", "mov rdx, r14", "mov rcx, r12", "call 0x5310810")
block(0x52cd0a8, "add r14, 0x28", "add rbx, -0x28", "movabs rax, 0x8000000000000000",
      "lea rsi, [r14 + 8]", "cmp r15, rax", "jne 0x52cd070", "jmp 0x52cd040")
block(0x531081d, "mov r14, rdx", "mov rdx, rsi", "mov rbx, rdi")
block(0x5310877, "mov dword ptr [rsp + 0x38], 2", "mov rdi, rsp", "lea rsi, [rsp + 0x18]",
      "call 0x5320910", "cmp qword ptr [rsp], r12", "jne 0x53108b7", "mov rdi, rsp",
      "lea rsi, [rsp + 0x18]", "mov rdx, r14", "call 0x5320130")
for va in (0x531ff6b, 0x53209fb):
    block(va, "mov esi, 0x2a", "mov ecx, 0x14", "xor r8d, r8d", "call qword ptr [0x64e4d08]")
for va, call in ((0x5321c2f, 0x57d00b0), (0x53201ff, 0x57cfd20)):
    block(va, "mov rdx, qword ptr [rdx]", "mov rdi, rsp", "mov rsi, r14", f"call {call:#x}")

# Bind the register calls and shared conversion slot to ELF64 records.
writes = [pc for pc, i in code.items() if JSON <= pc < ends[JSON] and
          any(i.reg_name(r) in ("rbx", "ebx", "bx", "bl", "bh") for r in i.regs_access()[1])]
check(writes == [0x504df0e, 0x504df71, 0x504e51a], "RBX definitions")
rela = sec[".rela.dyn"]
records = [(a, i, d) for a, i, d in struct.iter_unpack(
    "<QQq", read(".rela.dyn", rela["address"], rela["size"])) if a in (0x64df508, 0x64e4d08)]
check(len(records) == 2 and (0x64e4d08, 8, 0x2eabb50) in records, "conversion slot")
for a, i, d in records:
    if a == 0x64df508:
        check(i & 0xffffffff == 6 and d == 0, "GLOB_DAT")
        sym = sec[".dynsym"]["address"] + (i >> 32) * 24
        off = int.from_bytes(read(".dynsym", sym, 4), "little")
        check(read(".dynstr", sec[".dynstr"]["address"] + off, 7) == b"memcpy\0", "import")
    print("rela", hex(a), struct.pack("<QQq", a, i, d).hex())

# Independent row fixtures have distinct prefix and tail bytes. Exercise both the
# base+16 JSON projection and the advancing base+8 MessagePack cursor.
rows = [(bytes([0] * 19 + [1]), 0), (bytes(range(20)), 10_000), (bytes([255] * 20), 2**64 - 1)]
for n in (0, 1, len(rows)):
    for fill in (0, 255):
        data = b"".join(struct.pack("<8sQ20s4s", bytes([fill]) * 8, amount, user, bytes([fill]) * 4)
                        for user, amount in rows[:n])
        stride = code[0x504e0a5].disp
        check(len(data) == n * stride, "end pointer")
        for index, (user, amount) in enumerate(rows[:n]):
            base = index * stride
            positions = [(base + code[0x504e0ae].operands[1].imm, base + code[0x504e1f5].disp)]
            for first, step, key in ((0x5297b43, 0x5297b83, 0x5297b91), (0x52ccf60, 0x52ccfa0, 0x52ccf80)):
                pos = code[first].operands[1].imm + index * code[step].operands[1].imm
                positions.append((pos + code[key].disp, pos))
            for address, word in positions:
                check((data[address:address + 20], struct.unpack_from("<Q", data, word)[0]) == (user, amount),
                      "pair projection")
        print("fixture", n, fill, "bytes", len(data))

for pc in (0x504e0a5, 0x504e0ae, 0x504e137, 0x504e14e, 0x504e1f5, 0x504e207, 0x5297b43,
           0x5297b91, 0x52ccf60, 0x52cd034, 0x52cd0ba, 0x531089a):
    i = code[pc]
    bad = bytearray(i.bytes)
    bad[-1] ^= 1
    try:
        verify(pc, bad, [decoded(i)])
    except ValueError:
        print("rejected", hex(pc), bad.hex())
    else:
        raise ValueError(hex(pc))
