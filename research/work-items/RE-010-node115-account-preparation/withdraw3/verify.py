"""Read #115 FDE-qualified code for the central Withdraw3 route."""
from hashlib import sha256
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("assertions must be enabled")
image = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(image).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("Linux x86-64 #115", digest, "Capstone", capstone.__version__)
sections, index = unwind_index(image)
starts = {(r["start"], r["fde"]) for r in index}
extents = {r["start"]: r for r in eh_frame_records(image, sections)[1]}
sections = {s["name"]: s for s in sections}


def data(name):
    s = sections[name]
    return image[s["offset"]:s["offset"] + s["size"]]


decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
code = data(".text")
ins = {}
for start, end in [
    (0x2bda7c0, 0x2bdb225), (0x2c1e440, 0x2c1e91d), (0x246cd10, 0x246cdc8),
    (0x2c3bd50, 0x2c3c2ae), (0x2a8a770, 0x2a8a8df), (0x239e390, 0x239e4a1),
    (0x2a88af0, 0x2a88c86), (0x2a88380, 0x2a88641), (0x2a83ef0, 0x2a8498e),
    (0x2c3edb0, 0x2c3f38a), (0x2c39ab0, 0x2c3a00e),
]:
    frame = extents[start]
    assert frame["end"] == end and (start, frame["fde"]) in starts
    offset = start - sections[".text"]["address"]
    assert 0 <= offset <= len(code) - (end - start)
    raw = code[offset:offset + end - start]
    decoded = list(decoder.disasm(raw, start))
    assert sum(i.size for i in decoded) == len(raw)
    ins.update({i.address: i for i in decoded})
    print("FDE", hex(frame["fde"]), hex(start), hex(end), sha256(raw).hexdigest())

jump = ins[0x2bda83c]
table = jump.address + jump.size + jump.disp
assert table == 0x609f00
idx = 0xb6 - ins[0x2bda82d].operands[1].imm
offset = table + idx * 4 - sections[".rodata"]["address"]
delta, = struct.unpack_from("<i", data(".rodata"), offset)
assert idx == 48 and table + delta == 0x2bdab1e
print("SWITCH", hex(table), idx, hex(delta), hex(table + delta))

relas = {a: (kind, value) for a, kind, value in struct.iter_unpack("<QQq", data(".rela.dyn"))}
for site, slot, target in [(0x239e426, 0x64e5130, 0x420bdc0),
                           (0x2c3c243, 0x64df6a0, 0x1680c30)]:
    i = ins[site]
    assert i.address + i.size + i.disp == slot and relas[slot] == (8, target)
    print("RELATIVE", hex(site), hex(slot), hex(target))

# Exact central-call arguments, admission branches, flags, descriptor and
# result provenance. These checks are independent of the ELF identity gate.
expected = {
    0x2bdab1e: "add r15, 8", 0x2bdab2e: "call 0x2c1e440",
    0x2c1e459: "mov r12, rdx", 0x2c1e467: "call 0x2a8ab70",
    0x2c1e6fe: "lea rdx, [rsp + 0x20]", 0x2c1e70e: "call 0x2c202b0",
    0x2c1e71a: "jne 0x2c1e787", 0x2c1e743: "call 0x2c206b0",
    0x2c1e74f: "jne 0x2c1e82f", 0x2c1e75e: "movdqu xmm0, xmmword ptr [r12]",
    0x2c1e76a: "lea rdx, [rsp + 0x50]", 0x2c1e772: "mov rsi, qword ptr [rsp + 0xe8]",
    0x2c1e77d: "call 0x246cd10", 0x246cd21: "mov qword ptr [rsp + 0x18], 0",
    0x246cd38: "sub rsp, 8", 0x246cd4d: "lea r9, [rsp + 0x20]",
    0x246cd55: "xor ecx, ecx", 0x246cd57: "xor r8d, r8d",
    0x246cd5c: "push r10", 0x246cd5e: "push rax",
    0x246cd5f: "call 0x2c3bd50", 0x2c3bd61: "mov rbp, r9",
    0x2c3bd8c: "call 0x2a8a770", 0x2c3bd91: "movzx r14d, byte ptr [rax + 0x3c]",
    0x2c3bd96: "cmp r14d, 4", 0x2c3bd9a: "jne 0x2c3bebe",
    0x2c3bda0: "test byte ptr [r15 + 0x7b8], 1", 0x2c3bda8: "jne 0x2c3bece",
    0x2c3bebe: "test byte ptr [r15 + 0x7b9], 1", 0x2c3bec6: "jne 0x2c3bece",
    0x2c3bec8: "cmp r14d, 2", 0x2c3becc: "jae 0x2c3bf28",
    0x2c3bf28: "jne 0x2c3bdae", 0x2c3bf2e: "mov rax, qword ptr [rbp]",
    0x2c3bf32: "cmp eax, 2", 0x2c3bf35: "jb 0x2c3bece",
    0x2c3bee4: "call 0x2c3edb0", 0x2c3bee9: "jmp 0x2c3c208",
    0x2c3bdd7: "call 0x239e390", 0x239e438: "call rbx", 0x239e44c: "call r8",
    0x239e451: "jne 0x239e45b", 0x239e453: "mov cx, 0x186",
    0x239e459: "je 0x239e48a", 0x239e486: "mov cx, 0x1a2",
    0x2c3bddc: "cmp word ptr [rsp + 0x30], 0x1a2", 0x2c3bde3: "jne 0x2c3beee",
    0x2c3bf23: "jmp 0x2c3c1f9", 0x2c3bdf7: "cmp r8, qword ptr [r15 + 0x7d0]",
    0x2c3bdfe: "jae 0x2c3c21d", 0x2c3c249: "ud2",
    0x2c3be10: "imul rax, r8, 0x510", 0x2c3be42: "mov rcx, qword ptr [rax + rcx + 0x58]",
    0x2c3be4d: "sete al", 0x2c3be50: "xor r13, 1", 0x2c3be6b: "call 0x2a88af0",
    0x2c3be70: "lea rdi, [rsp + 0x120]", 0x2c3be78: "mov rsi, qword ptr [rsp + 0x1d0]",
    0x2c3be80: "mov rdx, qword ptr [rsp + 0x1d8]", 0x2c3be8b: "call 0x2c3edb0",
    0x2c3be90: "cmp r14d, 4", 0x2c3be94: "jne 0x2c3c10d",
    0x2c3beb4: "call 0x2a88380", 0x2c3beb9: "jmp 0x2c3c1b5",
    0x2c3c139: "call 0x2a83ef0", 0x2c3c148: "je 0x2c3c1b5",
    0x2c3c1b0: "call 0x2aae850", 0x2c3c1d9: "movaps xmm0, xmmword ptr [rsp + 0x120]",
    0x2c3c205: "movaps xmmword ptr [rbx], xmm0",
}


def check(site, i):
    decoded = (i.mnemonic + " " + i.op_str).strip()
    assert decoded == expected[site], (hex(site), decoded, expected[site])
    return decoded


for site in sorted(expected):
    i = ins[site]
    print(hex(site), i.bytes.hex(), check(site, i))

for site, byte in [(0x246cd21, 5), (0x2c3bda0, 3), (0x2c3bf35, 0),
                   (0x2c3bde3, 1), (0x2c3be42, 4), (0x2c3be94, 1),
                   (0x2c3c1d9, 4)]:
    raw = bytearray(ins[site].bytes)
    raw[byte] ^= 1
    changed = next(decoder.disasm(raw, site))
    try:
        check(site, changed)
    except AssertionError as error:
        print("REJECT", raw.hex(), error)
    else:
        raise AssertionError(hex(site))

# Compare each instruction to the arm 44 wrapper. Only trailing rel32/disp32
# fields may differ and their destinations must agree except at the inner calls.
vault, withdraw = 0x2c39ab0, 0x2c3bd50
span = extents[vault]["end"] - vault
assert span == extents[withdraw]["end"] - withdraw == 1374
changes = set()
count = different = off = 0
while off < span:
    a, b = ins[vault + off], ins[withdraw + off]
    assert a.size == b.size
    off += a.size
    count += 1
    if a.bytes == b.bytes:
        # A byte-equal rel32 call or data reference would change target.
        assert a.bytes[0] != 0xe8 and "rip" not in a.op_str
        continue
    different += 1
    assert a.size > 4 and a.bytes[:-4] == b.bytes[:-4]
    if a.bytes[0] == 0xe8:
        assert a.size == 5 and a.mnemonic == b.mnemonic == "call"
        left, right = a.operands[0].imm, b.operands[0].imm
        if left != right:
            assert (left, right) == (0x2c3f5e0, 0x2c3edb0)
            changes.add(b.address)
    else:
        for i in (a, b):
            assert "rip" in i.op_str and i.disp_size == 4 and i.disp_offset == i.size - 4
        left, right = (i.address + i.size + i.disp for i in (a, b))
        assert left == right
        if a.mnemonic == "call":
            assert relas[left][0] == 8
            print("SLOT", hex(left), hex(relas[left][1]))
    print("DIFF", hex(a.address), a.bytes.hex(), hex(left),
          hex(b.address), b.bytes.hex(), hex(right))
assert (count, different) == (267, 28)
assert changes == {0x2c3be8b, 0x2c3bee4, 0x2c3c035}
print("Arm 44 vs 48", span, "bytes", count, "instructions", different,
      "different encodings", len(changes), "distinct inner call sites")
