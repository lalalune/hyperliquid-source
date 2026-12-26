"""Check the annotation map row projection on node #115 without execution."""
import csv
import itertools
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


COLLECT, TREE, PAIR, KEY = 0x220c680, 0x238c900, 0x228dee0, 0x2296160
VALUES = (0x274abc0, 0x5177440, 0x5177db0)
HIGH = 1 << 63
code = {}
for start in (COLLECT, TREE, PAIR, KEY, *VALUES):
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


# Result and sink registers differ at the two pair calls. Neither changes RDX.
block(0x220c788, "lea r14, [rsp + 0xa0]")
block(0x220c7c1, "lea r15, [rsp + 0x70]", "lea rbx, [rbp + 4]",
      "lea r12, [rsp + 0x40]", "lea r13, [rsp + 0x10]",
      "cmp dword ptr [rsp + 0xa0], 2", "je 0x220c818", "jmp 0x220c870")
block(0x220c7f0, "mov rcx, qword ptr [rsp + 0x38]", "mov rdi, r15", "mov rsi, rax",
      "call 0x228dee0", "mov rax, qword ptr [rsp + 0x70]", "cmp rax, rbx",
      "jne 0x220c8f5", "cmp dword ptr [rsp + 0xa0], 2", "jne 0x220c870")
block(0x220c818, "mov rax, qword ptr [rsp + 0xa8]", "mov rcx, qword ptr [rsp + 0xb0]",
      "cmp rax, rcx", "jne 0x220c859", "movups xmm0, xmmword ptr [r14 + 0x18]",
      "movups xmmword ptr [r14 + 8], xmm0", "mov qword ptr [rsp + 0xb8], rax",
      "mov qword ptr [rsp + 0xc0], rcx", "mov rax, qword ptr [rsp + 0xa8]",
      "cmp rax, qword ptr [rsp + 0xb0]", "je 0x220c86b", "lea rcx, [rax + 0x78]",
      "mov qword ptr [rsp + 0xa8], rcx", "lea rdx, [rax + 8]", "jmp 0x220c878",
      "xor eax, eax", "jmp 0x220c865")
block(0x220c870, "mov rdi, r14", "call 0x238c900", "test rax, rax", "je 0x220c925",
      "cmp qword ptr [rsp + 0x10], rbp", "je 0x220c7f0", "mov rdi, r12",
      "mov rsi, rax", "mov rcx, r13", "call 0x228dee0")
returns = [pc for pc, i in code.items() if TREE <= pc < ends[TREE] and i.mnemonic == "ret"]
check(returns == [0x238c946, 0x238caf3], "tree returns")
block(0x238c943, "xor eax, eax", "pop rcx", "ret")
block(0x238cad1, "lea rax, [rsi + rcx*8]", "add rax, 0x4d8", "imul rdx, rcx, 0x70",
      "add rdx, rsi", "mov qword ptr [rdi + 8], r8", "mov qword ptr [rdi + 0x10], 0",
      "mov qword ptr [rdi + 0x18], r9", "pop rcx", "ret")

# Tuple formation, including register restoration across the optional reserve.
block(PAIR, "push rbp", "push r15", "push r14", "push r13", "push r12", "push rbx",
      "sub rsp, 0x68", "mov rbp, rdx", "mov rdx, rsi", "mov r14, rdi",
      f"movabs rbx, {HIGH:#x}", "cmp byte ptr [rcx + 0x1c], 2", "jne 0x228df0b",
      "xor eax, eax", "jmp 0x228df2a", "mov rsi, qword ptr [rcx + 0x10]",
      "cmp qword ptr [rcx], rsi", "je 0x228e0c2", "mov rax, qword ptr [rcx + 8]",
      "mov byte ptr [rax + rsi], 0x92", "inc rsi", "mov qword ptr [rcx + 0x10], rsi",
      "mov rax, rbx", "mov qword ptr [rsp + 0x28], rax", "mov qword ptr [rsp + 0x30], 1",
      "mov qword ptr [rsp + 0x38], 0", "mov qword ptr [rsp + 0x40], rcx",
      "mov dword ptr [rsp + 0x48], 2", "lea rdi, [rsp + 0x10]", "lea rsi, [rsp + 0x28]",
      "call 0x2296160", "lea r12, [rbx + 4]", "cmp qword ptr [rsp + 0x10], r12",
      "jne 0x228e033", "mov r15, qword ptr [rsp + 0x28]", "mov r13, qword ptr [rsp + 0x40]",
      "cmp r15, rbx", "je 0x228e00d")
block(0x228e0c2, "mov r12, rdx", "mov edx, 1", "mov r15, rcx", "mov ecx, 1",
      "mov r8d, 1", "mov rdi, r15", "call 0x231e050", "mov rcx, r15",
      "mov rdx, r12", "mov rsi, qword ptr [r15 + 0x10]", "jmp 0x228df18")
block(KEY, "push rbp", "push r15", "push r14", "push r13", "push r12", "push rbx",
      "sub rsp, 0x28", "mov r15, rsi", "mov rbx, rdi", f"movabs r12, {HIGH:#x}",
      "mov r13, qword ptr [rsi]", "mov rax, r13", "neg rax",
      "jno 0x2296192", "mov r14, qword ptr [r15 + 0x18]", "jmp 0x229622f",
      "mov qword ptr [rsp + 0x20], rdx")
block(0x2296218, f"movabs r12, {HIGH:#x}", "mov qword ptr [r15], r12",
      "mov rdx, qword ptr [rsp + 0x20]", "mov rbx, qword ptr [rsp + 0x10]",
      "mov rdx, qword ptr [rdx]", "mov rdi, rsp", "mov rsi, r14", "call 0x25e9f10")
block(0x228dfa4, "mov qword ptr [rsp + 0x60], rbp")
block(0x228e004, "mov rbp, qword ptr [rsp + 0x60]", "lea r12, [rbx + 4]",
      "lea rdi, [rsp + 0x10]", "mov rsi, rbp", "mov rdx, r13", "call 0x274abc0",
      "cmp qword ptr [rsp + 0x10], r12", "jne 0x228e089", "lea rsi, [rsp + 0x28]",
      "mov rdi, r14", "call 0x22999e0")


def count_prefix(base, reg, spills, flag, inline_keys, array, map_call, seq_call):
    d, n, k = spills
    block(base, "push rbp", "push r15", "push r14", "push r13", "push r12", "push rbx",
          "sub rsp, 0x38" if inline_keys else "sub rsp, 0x48", "mov r15, rdx", "mov r14, rsi",
          "mov rbx, rdi" if inline_keys else "mov r12, rdi")
    block(base + 0x17, "mov eax, 0xf6401a", "xor eax, dword ptr [rsi + 0x60]",
          "or eax, dword ptr [rsi + 0x64]", "sete bpl", f"mov {reg}, dword ptr [rsi + 0x68]",
          "xor ecx, ecx", f"or eax, {reg}", "setne cl", "mov r13, qword ptr [rsi + 0x10]",
          "cmp r13, 1", "sbb ecx, -1", "mov rax, qword ptr [rsi + 0x28]",
          f"mov qword ptr [rsp + {d:#x}], rax", "cmp rax, 1", "sbb ecx, -1",
          "mov rax, qword ptr [rsi + 0x48]", "xor edx, edx", f"mov qword ptr [rsp + {n:#x}], rax",
          "neg rax", "setno dl", "add edx, ecx", "mov rax, qword ptr [rsi + 0x40]",
          f"mov qword ptr [rsp + {k:#x}], rax", "cmp rax, 1", "sbb edx, -1",
          f"cmp byte ptr [r15 + {flag:#x}], 0", f"je {array:#x}", "lea rdi, [rsp + 8]",
          "mov rsi, r15", f"call {map_call:#x}")
    block(array, "lea rdi, [rsp + 8]", "mov rsi, r15", f"call {seq_call:#x}")
    if inline_keys:
        stores = [i for pc, i in code.items() if base <= pc < ends[base]
                  and i.mnemonic == "mov" and i.op_str.startswith("byte ptr")]
        check(bytes(i.operands[-1].imm for i in stores) == b"\xa1l\xa1c\xa1d\xa1n\xa1k", "markers")
        print("inline", *(f"{i.address:#x}={i.bytes.hex()}" for i in stores))


count_prefix(VALUES[0], "r12d", (48, 40, 32), 27, True, 0x274ac6e, 0x25e7540, 0x25e7c10)
count_prefix(VALUES[1], "r12d", (48, 40, 32), 27, True, 0x51774ee, 0x57cdfd0, 0x57cee80)
count_prefix(VALUES[2], "ebx", (32, 48, 40), 11, False, 0x5177e62, 0x57ce100, 0x57ceba0)
for va, label in zip((0x5177e98, 0x5177efb, 0x5177f44, 0x5177f8a, 0x5177fc9), b"lcdnk"):
    i = code[va]
    key = va + i.size + i.disp
    check(read(".rodata", key, 1) == bytes([label]), "borrowed label")
    block(va, f"lea rsi, [{key:#x}]", "mov edx, 1", "mov rdi, r15", "call 0x57cf860")

# Check that changing storage leaves the two addresses' logical contents intact.
stride = code[0x220c859].disp
skip = code[0x220c865].disp
key_step = code[0x238cad1].operands[1].mem.scale
keys = code[0x238cad5].operands[1].imm
width = code[0x238cadb].operands[2].imm
check(width + skip == stride and skip == key_step == 8, "projection")
# Independent layouts: eleven packed values end at the parent slot +0x4d0.
rows = [((HIGH + i + 1).to_bytes(8, "little"), bytes((j + i) % 256 for j in range(112)))
        for i in range(11)]
ring = b"".join(key + record for key, record in rows)
tree = b"".join(record for _, record in rows) + bytes(8) + b"".join(key for key, _ in rows)
for index, (key, record) in enumerate(rows):
    pos = index * stride
    check(key == ring[pos:pos + skip] == tree[keys + index * key_step:keys + (index + 1) * key_step]
          and record == ring[pos + skip:pos + stride] == tree[index * width:(index + 1) * width], "row")
    print("index", index, "deque", pos, pos + skip, "node", keys + index * key_step, index * width)

# Independent offset fixtures in l,c,d,n,k order. Compare against all three prefixes.
for mask in itertools.product((0, 1), repeat=5):
    l, c, d, n, k = mask
    for changed_word in range(3):
        record = bytearray(112)
        time = [0xf6401a, 0, 0]
        time[changed_word] ^= l
        struct.pack_into("<III", record, 96, *time)
        for off, value in ((16, c), (40, d), (72, 0 if n else HIGH), (64, k)):
            struct.pack_into("<Q", record, off, value)
        for base in VALUES:
            offsets = [i.disp for pc, i in code.items() if base <= pc < base + 0x70
                       and "ptr [rsi +" in i.op_str]
            a, b, z, length_c, length_d, optional, length_k = offsets
            test = (struct.unpack_from("<I", record, a)[0] ^ code[base + 0x17].operands[1].imm)
            test |= struct.unpack_from("<I", record, b)[0] | struct.unpack_from("<I", record, z)[0]
            count = int(test != 0) + int(struct.unpack_from("<Q", record, optional)[0] != HIGH)
            for off in (length_c, length_d, length_k):
                count += 1 - int(struct.unpack_from("<Q", record, off)[0] < 1)
            check(count == sum(mask), "count")
print("presence masks 32")
for pc in (0x220c859, 0x220c865, 0x238cad5, 0x238cadb, 0x220c895, 0x228df58,
           0x229622f, 0x228e018, 0x274abdc, 0x517745c, 0x5177dcc, 0x5177e9f):
    i = code[pc]
    bad = bytearray(i.bytes)
    bad[-1] ^= 1
    try:
        verify(pc, bad, [decoded(i)])
    except ValueError:
        print("rejected", hex(pc), bad.hex())
    else:
        raise ValueError(hex(pc))
