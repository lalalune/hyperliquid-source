"""Check the key and tuple guards of the node #115 rate sequence without execution."""
import csv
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


PARENT = 0x52888f0
KEYS = (0x531fe80, 0x5320910)
HIGH = 1 << 63
code = {}
for start in (PARENT, *KEYS):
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


# Both iterator paths yield RBX (key) and R12 (value) before the sink test.
block(0x5288a44, "cmp dword ptr [rsp + 0x110], 2", "je 0x5288a8e", "jmp 0x5288b00")
block(0x5288a8e, "mov rbx, qword ptr [rsp + 0x118]", "mov rax, qword ptr [rsp + 0x120]",
      "cmp rbx, rax", "jne 0x5288ad5", "lea rcx, [rsp + 0x110]",
      "movups xmm0, xmmword ptr [rcx + 0x18]", "movups xmmword ptr [rcx + 8], xmm0",
      "mov qword ptr [rsp + 0x128], rbx", "mov qword ptr [rsp + 0x130], rax",
      "mov rbx, qword ptr [rsp + 0x118]", "cmp rbx, qword ptr [rsp + 0x120]",
      "je 0x5288aef", "lea rax, [rbx + 0x30]", "mov qword ptr [rsp + 0x118], rax",
      "lea r12, [rbx + 0x18]", "test rbx, rbx", "jne 0x5288b1c", "jmp 0x52890a7")
block(0x5288b00, "lea rdi, [rsp + 0x110]", "call 0x5133d90",
      "mov rbx, rax", "mov r12, rdx", "test rbx, rbx", "je 0x52890a7")
block(0x5288b1c, "mov rsi, qword ptr [rsp + 0x90]", f"movabs rax, {HIGH:#x}",
      "cmp rsi, rax", "jne 0x5288b50", "mov r14, qword ptr [rsp + 0xb8]",
      "cmp byte ptr [r14 + 0xc], 2", "jne 0x5288b70", "xor eax, eax", "jmp 0x5288ba3")
block(0x5288b50, "cmp byte ptr [rsp + 0xac], 2", "jne 0x5288cd0", "xor eax, eax", "jmp 0x5288d02")
block(0x5288b91, "mov byte ptr [rax + rsi], 0x92", "inc qword ptr [r13 + 0x10]",
      f"movabs rax, {HIGH:#x}")
block(0x5288ce9, "mov byte ptr [rcx + rax], 0x92", "inc rax",
      "mov qword ptr [rsp + 0xa0], rax", f"movabs rax, {HIGH:#x}")
block(0x5288a2c, f"movabs rax, {HIGH:#x}", "add rax, 4", "mov qword ptr [rsp + 0x18], rax")


def check_key(base, array, string):
    # Offsets relative to either helper, including branches around error exits.
    block(base, "push rbp", "push r15", "push r14", "push r13", "push r12", "push rbx",
          "sub rsp, 0x58", "mov r15, rsi", "mov rbx, rdi", f"movabs r12, {HIGH:#x}",
          "mov r13, qword ptr [rsi]", "mov rax, r13", "neg rax", f"jno {base+0x32:#x}",
          "mov r14, qword ptr [r15 + 0x18]", f"jmp {base+0xd4:#x}",
          "mov qword ptr [rsp + 0x18], rdx", "mov r14, qword ptr [r15 + 0x18]",
          "mov edx, dword ptr [r15 + 0x20]", "lea rdi, [rsp + 0x20]", "mov rsi, r14",
          f"call {array:#x}", "mov rax, qword ptr [rsp + 0x20]", "cmp rax, 2",
          f"jne {base+0x125:#x}", "mov qword ptr [rsp + 0x10], r13",
          "mov qword ptr [rsp + 8], rbx", "mov r13, qword ptr [r15 + 8]",
          "mov rbx, qword ptr [r15 + 0x10]", "test rbx, rbx", f"je {base+0xa8:#x}")
    # Only capacity zero or HIGH is supplied by this caller. Zero starts with length zero.
    block(base + 0xa8, "mov rsi, qword ptr [rsp + 0x10]", "test rsi, rsi",
          f"je {base+0xbd:#x}")
    block(base + 0xbd, f"movabs r12, {HIGH:#x}", "mov qword ptr [r15], r12",
          "mov rdx, qword ptr [rsp + 0x18]", "mov rbx, qword ptr [rsp + 8]",
          "xorps xmm0, xmm0", "movups xmmword ptr [rsp + 0x3a], xmm0",
          "movaps xmmword ptr [rsp + 0x30], xmm0", "movaps xmmword ptr [rsp + 0x20], xmm0",
          "lea rdi, [rsp + 0x20]", "mov esi, 0x2a", "mov ecx, 0x14", "xor r8d, r8d",
          "call qword ptr [0x64e4d08]", "mov rdi, r14", "mov rsi, rax", f"call {string:#x}",
          "cmp rax, 2", f"jne {base+0x118:#x}", "add r12, 4", "mov qword ptr [rbx], r12",
          f"jmp {base+0x156:#x}", "mov qword ptr [rbx + 8], rax",
          "mov qword ptr [rbx + 0x10], rdx", "mov qword ptr [rbx], r12",
          f"jmp {base+0x156:#x}", "mov rcx, qword ptr [rsp + 0x28]", "mov qword ptr [rbx], r12",
          "mov qword ptr [rbx + 8], rax", "mov qword ptr [rbx + 0x10], rcx",
          f"jmp {base+0x156:#x}")
    block(base + 0x156, "add rsp, 0x58", "pop rbx", "pop r12", "pop r13", "pop r14",
          "pop r15", "pop rbp", "ret")


def sink(index, start, offset, key, failure, header, value, element, array, string):
    def at(n):
        return f"[rsp + {offset+n:#x}]"

    parent = ["lea rax, [rsp + 0x90]"] if index else []
    reg = "rax" if index else "r14"
    block(start, f"mov qword ptr {at(0)}, rax", f"mov qword ptr {at(8)}, 1",
          f"mov qword ptr {at(16)}, 0", *parent, f"mov qword ptr {at(24)}, {reg}",
          f"mov dword ptr {at(32)}, 2", "mov rdi, rsp", f"lea rsi, {at(0)}", "mov rdx, rbx",
          f"call {key:#x}", "mov rax, qword ptr [rsp + 0x18]", "cmp qword ptr [rsp], rax",
          f"jne {failure:#x}", f"mov rbx, qword ptr {at(0)}", f"mov r13, qword ptr {at(24)}",
          f"movabs rax, {HIGH:#x}", "cmp rbx, rax", f"je {value:#x}",
          f"mov edx, dword ptr {at(32)}", f"lea rdi, {'[rsp + 0xe8]' if index else '[rsp + 0x20]'}",
          "mov rsi, r13", f"call {array:#x}")
    block(header, f"call {array:#x}")
    block(value, "mov rdi, rsp", "mov rsi, r12", "mov rdx, r13", f"call {element:#x}")
    check_key(key, array, string)


sink(0, 0x5288ba3, 0x60, KEYS[0], 0x5288ec0, 0x5288c15, 0x5288c91,
     0x5a02460, 0x57ceba0, 0x57cf860)
sink(1, 0x5288d02, 0xc0, KEYS[1], 0x5288e70, 0x5288d94, 0x5288e2a,
     0x5a02200, 0x57cee80, 0x57cf5d0)

# Rule out additional direct entries into the tuple setup or the apparently live
# header basic blocks. These end at the header calls, not at the success targets.
for start, header, branch in ((0x5288ba3, 0x5288c15, 0x5288b44),
                              (0x5288d02, 0x5288d94, 0x5288b60)):
    sources = {pc for pc, i in code.items() if PARENT <= pc < ends[PARENT]
               and i.mnemonic.startswith("j") and start <= int(i.op_str, 16) <= header}
    check(sources == {branch}, "additional entry")
    print("inbound", hex(branch), hex(start), "excluded on success", hex(header))

# Deliberately exercise a distinct valid instruction in each mutated comparison.
for pc in (0x5288ae1, 0x5288b31, 0x5288bd5, 0x5288d4b, 0x5288c00, 0x5288d7c,
           0x531ff47, 0x53209d7, 0x531ff8f, 0x5320a1f):
    i = code[pc]
    changed = bytearray(i.bytes)
    changed[-1] ^= 1
    try:
        verify(pc, changed, [decoded(i)])
    except ValueError:
        print("rejected", hex(pc), changed.hex())
    else:
        raise ValueError(hex(pc))
