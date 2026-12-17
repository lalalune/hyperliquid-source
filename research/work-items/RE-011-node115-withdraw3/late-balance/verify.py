"""Check #115 rejection branches and the late balance read from the ELF."""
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
    (0x2c3edb0, 0x2c3f38a), (0x4482830, 0x4482944), (0x446bdd0, 0x446bf59),
    (0x447db40, 0x447df3c), (0x44d83f0, 0x44d8583),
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

relas = {a: (kind, value) for a, kind, value in struct.iter_unpack("<QQq", data(".rela.dyn"))}
for site, slot, target in [
    (0x2c3ef1b, 0x64e4e60, 0x43099f0), (0x2c3ef64, 0x64e6b38, 0x46aa250),
    (0x2c3f1bb, 0x64e7b98, 0x4302190), (0x2c3f28d, 0x64e7ba0, 0x4482830),
    (0x4482880, 0x64e5078, 0x446bdd0), (0x446be39, 0x64e6d20, 0x3beb980),
    (0x44828a1, 0x64e7170, 0x447db40), (0x2c3f2c6, 0x64e7ba8, 0x44d83f0),
]:
    i = ins[site]
    assert i.mnemonic == "call" and "rip" in i.op_str
    assert site + i.size + i.disp == slot and relas[slot] == (8, target)
    print("RELATIVE", hex(site), i.bytes.hex(), hex(slot), hex(target))

expected = {
    0x2c3eddb: "cmp r15, 0x65", 0x2c3eddf: "jae 0x2c3ee2c",
    0x2c3ede5: "cmp r13, 0x65", 0x2c3ede9: "jae 0x2c3ee28",
    0x2c3ee2c: "mov word ptr [rdi], 0x158",
    0x2c3eeb3: "mov edx, 0x3e8", 0x2c3eebb: "jo 0x2c3f128",
    0x2c3ef06: "cmp rbx, rax", 0x2c3ef09: "jbe 0x2c3efae",
    0x2c3efae: "mov word ptr [rcx], 0x5d",
    0x2c3ef85: "test r13, r13", 0x2c3ef8f: "je 0x2c3f105",
    0x2c3f105: "mov ax, 0x31", 0x2c3f116: "cmp rax, qword ptr [rcx + 0xd68]",
    0x2c3f11d: "jbe 0x2c3f160", 0x2c3f11f: "mov ax, 0x28",
    0x2c3f1c1: "cmp word ptr [rsp + 0x10], 0x1a2", 0x2c3f1c8: "jne 0x2c3f304",
    0x2c3f30e: "mov word ptr [rbp], 0xbb",
    0x2c3f206: "je 0x2c3f31d", 0x2c3f23b: "je 0x2c3f31d",
    0x2c3f28a: "mov rcx, r13", 0x2c3f29d: "jne 0x2c3f32c",
    0x4482843: "mov r13, rcx", 0x448284c: "mov rax, rcx",
    0x448284f: "mov cx, 0x5f", 0x4482853: "sub rax, qword ptr [rsi + 0x4c0]",
    0x448285a: "cmovae r15, rax", 0x448285e: "jbe 0x44828dc",
    0x446be34: "mov ecx, 4", 0x448288f: "mov cx, 0x34",
    0x4482893: "cmp rax, r13", 0x4482896: "jb 0x44828dc",
    0x44828b9: "call 0x4482950", 0x44828dc: "mov word ptr [rbx], cx",
}


def check(site, i):
    actual = i.mnemonic + " " + i.op_str
    assert actual == expected[site], (hex(site), actual, expected[site])
    return actual


for site in expected:
    i = ins[site]
    print(hex(site), i.bytes.hex(), check(site, i))
assert [a for a, i in ins.items() if 0x4482830 <= a <= 0x4482880 and i.mnemonic == "call"] == [0x4482880]

for site, mask in [(0x448285e, 4), (0x4482896, 4), (0x2c3ef09, 4)]:
    raw = bytearray(ins[site].bytes)
    raw[int(raw[0] == 0x0f)] ^= mask  # jbe <-> jb
    try:
        check(site, next(decoder.disasm(raw, site)))
    except AssertionError as error:
        print("REJECT", raw.hex(), error)
    else:
        raise AssertionError(hex(site))
