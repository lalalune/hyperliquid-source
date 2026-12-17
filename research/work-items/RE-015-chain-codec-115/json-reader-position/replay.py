"""RE-015 #115. Decode linked names and diagnostic templates for the Rust probe."""
import hashlib
import struct
import subprocess
import sys

import capstone

sys.path.insert(0, "tools")
import re015_chain_codec_115 as codec

assert __debug__
raw = codec.TARGET.read_bytes()
assert hashlib.sha256(raw).hexdigest() == codec.SHA115
print("RE-015 #115", codec.SHA115, sys.version.split()[0], capstone.__version__, flush=True)
image = codec.Image(raw)
frames = {r["start"]: r for r in codec.fde_extents.fde_extents(raw)[1]}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def decode(va):
    frame = frames[va]
    code = image.read(va, frame["end"] - va)
    print("FDE", hex(frame["fde"]), hex(va), hex(frame["end"]), hashlib.sha256(code).hexdigest())
    insns = list(md.disasm(code, va))
    assert sum(i.size for i in insns) == len(code)
    for i in insns:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    return insns


def dest(i):
    return i.address + i.size + i.disp if i.disp else i.operands[0].imm


def block(va):
    return {i.address-va: i for i in decode(va)}


slots = [0x64e0b08, 0x64df4a0, 0x64eb010, 0x64eb018, 0x64fdc08, 0x64fdc00]
rel = image.relative_addends(slots)
for slot in slots:
    print("RELATIVE", hex(slot), hex(rel[slot][0]), hex(rel[slot][1]))
assert [rel[s][1] for s in slots] == [
    0x5c54800, 0x635de30, 0x64fdc08, 0x64fdc00, 0x47562d0, 0x4756570]

for key, value, visitor, fix, build in [
    (0x1ded990, 0x1e220f0, 0x2690d70, 0x2cf8390, 0x1d77b20),
    (0x3f7be60, 0x3fbaf10, 0x46826b0, 0x4671240, 0x3ef3450),
]:
    for va, offset, error, call in [(key, 175, 367, 378), (value, 201, 260, 268)]:
        reader = block(va)
        assert dest(reader[offset]) == visitor
        assert reader[offset+5].op_str.endswith(", 1")
        assert reader[offset+10].mnemonic == "je" and dest(reader[offset+10]) == va+error
        assert reader[error].operands[1].mem.disp == reader[offset+5].operands[0].mem.disp + 8
        assert dest(reader[call]) == fix
    f = block(fix)
    assert f[7].op_str == "qword ptr [rdi + 0x18], 0"
    assert f[12].mnemonic == "jne" and dest(f[12]) == fix+47
    assert dest(f[20]) == build and dest(f[38]) == slots[1]
    assert f[28].operands[1].imm == 40
    t = block(build)
    assert [t[k].operands[1].mem.disp for k in (11, 15, 7)] == [24, 32, 40]
    assert dest(t[22]) == 0x5c56920 and dest(t[40]) == slots[0]

syntax = block(rel[slots[0]][1])
line_offset, col_offset = [syntax[k].operands[0].mem.disp for k in [21, 26]]
assert (line_offset, col_offset, syntax[31].operands[1].imm) == (24, 32, 40)
pos = block(0x5c56920)
assert [dest(pos[k]) for k in (26, 92)] == slots[2:4]
assert pos[0x37].op_str == "r12, [rdx + 1]"
assert pos[0x70].op_str == "rax" and pos[0x70].mnemonic == "inc"
assert pos[0x75].mnemonic == "sub" and pos[0x75].op_str == "rbx, r12"
for idx, fallback in [(4, 0x4756370), (5, 0x47569d0)]:
    dispatch = block(rel[slots[idx]][1])
    assert dest(dispatch[24]) == fallback
    block(fallback)

# SliceRead bounds already satisfied by passing exactly the consumed prefix.
# Model reverse lookup and count separately using their linked needle operands.
reverse, count = [bytes([pos[k].operands[1].imm]) for k in (36, 102)]
assert reverse == count == b"\n"
vectors = bytearray()
prefixes = [bytes(10 if mask >> j & 1 else 13 for j in range(n))
            for n in range(12) for mask in range(1 << n)]
prefixes += [b"\n"*n+b'  "\xc3\xa9\\u0061"' for n in (0, 15, 16, 31, 32, 255, 4096)]
for prefix in prefixes:
    start = prefix.rfind(reverse) + 1
    for line, column in [(0, 0), (0, 76), (7, 0), (2**64-1, 23)]:
        expected = (line, column) if line else (
            prefix[:start].count(count)+1, len(prefix)-start)
        vectors.extend(struct.pack("<5Q", len(prefix), line, column, *expected)+prefix)
probe = ["work/chain-position"]
subprocess.run(probe, input=vectors, check=True)
print("matched", len(prefixes)*4, hashlib.sha256(vectors).hexdigest())
for index in (24, 32, 80+24, 80+32):
    bad = vectors.copy()
    bad[index] ^= 1
    result = subprocess.run(probe, input=bad, capture_output=True)
    assert result.returncode and b"assertion" in result.stderr
    print("rejected flipped byte", index)
