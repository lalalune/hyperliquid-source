# SPDX-License-Identifier: MIT
"""Read-only #115 token_to_genesis binding. Run from the repository root."""
import functools
import hashlib
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_RET
from elftools.elf.elffile import ELFFile

ROOT = Path("research/work-items")
SEQ = ROOT / "RE-002-i3929-l1map-rmp-sequences"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OUTER, LOOP = 0x3c13960, 0x412eff0
if not __debug__:
    raise SystemExit("enable Python assertions")


def digest(data):
    return hashlib.sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
assert digest(image) == SHA
print("node115", SHA)
with node.open("rb") as stream:
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64"
    sections = {k: elf.get_section_by_name(k).header for k in (".text", ".eh_frame", ".rodata")}


def read(section, va, n):
    h = sections[section]
    off = va - h.sh_addr
    assert 0 <= off <= h.sh_size - n
    return image[h.sh_offset + off:h.sh_offset + off + n]


rows = {r["start"]: r for r in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]}
with open("work/index/node-115-fde.tsv") as stream:
    next(stream)
    index = {int(t[0], 16): t for t in map(str.split, stream)}

cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


@functools.cache
def function(a):
    t = index[a]
    p, cie = int(t[4], 16), int(t[5], 16)
    # Both selected CIEs use signed PC-relative 32-bit initial locations.
    _, back, rel, size = struct.unpack("<IIiI", read(".eh_frame", p, 16))
    assert p + 4 - back == cie and p + 8 + rel == a and size == int(t[2])
    assert a + size == int(t[1], 16) and t[3] == ".text"
    body = read(".text", a, size)
    if a in rows:
        assert digest(body) == rows[a]["target_body_sha256"] and rows[a]["bytes"] == size
    code = {i.address: i for i in cs.disasm(body, a)}
    assert sum(i.size for i in code.values()) == size
    print(f"FDE {a:#x}+{size} {rows[a]['id'] if a in rows else 'unregistered'}")
    return code


def path(code, *via):
    # Require instruction-aligned intraprocedural paths, treating calls as returning.
    for start, end in zip(via, via[1:]):
        pending, seen = [start], set()
        while pending:
            a = pending.pop()
            if a in seen or a not in code:
                continue
            seen.add(a)
            if a == end:
                break
            i = code[a]
            if i.group(CS_GRP_JUMP):
                pending.append(i.operands[0].imm)
            if i.mnemonic not in ("jmp", "ud2") and not i.group(CS_GRP_RET):
                pending.append(a + i.size)
        assert end in seen, (hex(start), hex(end))


def expect(code, a, s):
    i = code[a]
    assert i.mnemonic + " " + i.op_str == s, hex(a)


def call(code, a):
    i = code[a]
    assert i.mnemonic == "call" and i.bytes[0] == 0xe8
    return i.operands[0].imm


def check_key(data, word):
    assert data == word


def key(code, a, word):
    i = code[a]
    assert i.mnemonic == "lea" and i.op_str.startswith("rsi, [rip ")
    expect(code, a + i.size, f"mov edx, {len(word):#x}")
    va = a + i.size + i.disp
    check_key(read(".rodata", va, len(word)), word)
    print(f"key {a:#x} -> {va:#x}/{len(word)} {word.decode()}")
    return va


outer, loop = function(OUTER), function(LOOP)
name = key(outer, 0x3c140cb, b"token_to_genesis")
key(outer, 0x3c141a6, b"token_to_max_supply")
string_writer = call(outer, 0x3c140dc)
assert call(outer, 0x3c141b7) == string_writer
expect(outer, 0x3c139da, "mov r15, qword ptr [r15]")
expect(outer, 0x3c140eb, "lea rsi, [r15 + 0x570]")
expect(outer, 0x3c141c6, "lea rsi, [r15 + 0x590]")
expect(outer, 0x3c14142, "mov r8d, 2")
expect(outer, 0x3c14148, "mov qword ptr [rsp + 8], r8")
expect(outer, 0x3c1417e, "lea rdx, [rsp + 8]")
assert call(outer, 0x3c14188) == LOOP
for arm in (0x3c140f7, 0x3c14129):
    path(outer, OUTER, 0x3c139da, 0x3c140cb, 0x3c140dc, 0x3c140eb, arm,
         0x3c14148, 0x3c1417e, 0x3c14188, 0x3c141a6, 0x3c141c6)
split = function(call(outer, 0x3c14129))
for a, reg in zip((0x4561ec1, 0x4561ecc, 0x4561ed7), ("rcx", "rdx", "rdi")):
    expect(split, a, f"lea {reg}, [{reg} + {reg}*2]")
    expect(split, a + 4, f"shl {reg}, 5")
expect(loop, 0x412f00a, "cmp dword ptr [rdx], 2")
expect(loop, 0x412f1cf, "lea rax, [rbx + 0x60]")
expect(loop, 0x412f1db, "lea r12, [rbx + 8]")
tree = call(loop, 0x412f203)
function(tree)
assert "Iter<K,V>" in rows[tree]["label"]
expect(loop, 0x412f20b, "mov r12, rdx")
expect(loop, 0x412f21f, "cmp rsi, rbp")
expect(loop, 0x412f222, "jne 0x412f240")
print(f"outer +0x570 -> {LOOP:#x} split stride=3<<5 ring=96 value=+8 tree={tree:#x}:rdx")

# Select registered candidates without consulting either value-call displacement.
reserve = call(loop, 0x412f6f1)
path(loop, LOOP, 0x412f3ab, 0x412f6f1)
choices, rejected = [], []
for label, size, peer, count in (("SpotGenesis", 760, string_writer, 3),
                                 ("tokgen::TokenGenesis", 1083, reserve, 7)):
    candidates = [a for a, r in rows.items() if r["component"] == "assets"
                  and r["bytes"] == size and label in r["label"]]
    matched = []
    for a in sorted(candidates):
        code = function(a)
        if sum(call(code, i.address) == peer for i in code.values()
               if i.bytes[0] == 0xe8) == count:
            matched.append(a)
    assert len(candidates) >= 2 and len(matched) == 1
    choices.append(matched[0])
    rejected.append(set(candidates) - set(matched))
    print(f"{label} peer={peer:#x} x{count} selects {matched[0]:#x} of {len(candidates)}")

borrowed, owned = map(function, choices)
for a, word in zip((0x3bfdffc, 0x3bfe0f1, 0x3bfe1ed),
                   (b"user_balances", b"existing_token_balances", b"blacklist_users")):
    key(borrowed, a, word)
expect(owned, 0x3bfdb51, "mov r14, rsi")
expect(owned, 0x3bfdbdd, "mov rax, qword ptr [r14]")
expect(owned, 0x3bfdd05, "mov rax, qword ptr [r14 + 0x20]")
expect(owned, 0x3bfddd0, "add r14, 0x40")
path(owned, choices[1], 0x3bfdbdd, 0x3bfdca0, 0x3bfdd05, 0x3bfddc4, 0x3bfddd0, 0x3bfde37)
print("owned row offsets 0x08,0x28,0x48 calls", *(hex(call(owned, a)) for a in
      (0x3bfdca0, 0x3bfddc4, 0x3bfde37)))

doc = json.loads((SEQ / "records.json").read_bytes())
record, = [r for r in doc["records"] if r["start"] == LOOP]
model = doc["models"][record["model"]]
n = model["size"]
assert n == rows[LOOP]["bytes"] and doc["target_sha256"] == SHA
target = read(".text", LOOP, n)


def differences(data):
    return {i for i, (x, y) in enumerate(zip(data, target, strict=True)) if x != y}


def source(file, sha, off):
    data = (SEQ / file).read_bytes()
    assert digest(data) == doc[sha]
    return data[off:off+n]


raw = source("bodies.bin", "bodies_sha256", model["offset"])
placed = source("placed.bin", "placed_sha256", record["source_offset"])
diff = differences(placed)
# The compact catalogue omits this vector. Keep the complete list from 7d2f6c337ac8.
assert rows[LOOP]["id"] == "node115-l1seq-412eff0"
assert digest(placed) == (
    "bb6c6435a16be77a1c3c9d95da836693778759e1af1a0bf81c88ed19b264c8a8")
assert sorted(diff) == [
    532, 533, 534, 535, 708, 709, 710, 899, 900, 901, 902, 1061, 1062, 1063, 1292, 1293,
    1294, 1295]
assert len(diff) == rows[LOOP]["bytes"] - rows[LOOP]["raw_equal_bytes"] == 18
if "raw_difference_offsets" in rows[LOOP]:
    assert sorted(diff) == rows[LOOP]["raw_difference_offsets"]
assert len(differences(raw)) == 101 and len(diff) == 18
print("unplaced equal=2019/2120 registered=2102/2120 diff", sorted(diff))
def check_field(dest, off, addend):
    predicted = struct.pack("<i", dest + addend - (LOOP + off))
    assert target[off:off+4] == predicted
    return predicted


def reject(label, check, *args):
    try:
        check(*args)
    except AssertionError:
        print("rejected", label)
    else:
        raise ValueError(label)


for dest, twins, arm, key_site, site in zip(choices, rejected, (0x412f224, 0x412f240),
                                     (0x412f2b3, 0x412f414), (0x412f372, 0x412f4fb)):
    for via in (0x412f1db, 0x412f20b):
        path(loop, LOOP, via, 0x412f217, arm, key_site, site)
    expect(loop, site-9, "mov rdi, rsp")
    expect(loop, site-6, "mov rsi, r12")
    expect(loop, site-3, "mov rdx, r13")
    off = site + 1 - LOOP
    field, = [x for x in model["fields"] if x[0] == off]
    assert field[1:3] == [4, -4] and "VVt1" in field[3] and "serialize" in field[3]
    predicted = check_field(dest, off, field[2])
    for twin in sorted(twins):
        reject(f"wrong writer {twin:#x}", check_field, twin, off, field[2])
    assert call(loop, site) == dest and target[off:off+4] == predicted
    assert raw[off:off+4] == placed[off:off+4] == bytes(4)
    diff -= set(range(off, off+4))
    print(f"key-call={call(loop,key_site):#x} value={site:#x} +{off:#x} PLT32 A=-4 "
          f"00000000 predicted=actual={predicted.hex()} -> {dest:#x}")
assert len(diff) == 10
print("peer predictions 8/8 equal, residual offsets", sorted(diff))

# Recheck the exact child's object record, including all bytes outside its ELF fields.
child = ROOT / "RE-004-i3908-assets-token-genesis-ser"
row, = [r for r in json.loads((child / "records.json").read_bytes())["records"]
        if r["start"] == choices[1]]
start = row["source_offset"]
built = (child / "bodies.bin").read_bytes()[start:start+row["built_bytes"]]
assert digest(built) == row["source_body_sha256"]
mask = {r["offset"] + k for r in row["relocations"] for k in range(r["width"])}
assert len(mask) == 44 and len(built) == 1083


def check_child(data):
    original = read(".text", choices[1], 1083)
    delta = {i for i, (x, y) in enumerate(zip(data, original, strict=True)) if x != y}
    assert delta <= mask and len(delta) == 34


check_child(built)
print("token_genesis_ser child raw=1049/1083 RELA=44 outside=1039/1039")
bad = bytearray(built)
bad[0x3bfddd0 - choices[1] + 3] ^= 1
reject("corrupt child blacklist offset", check_child, bad)
bad = bytearray(read(".rodata", name, 16))
bad[-1] ^= 1
reject("corrupt field name", check_key, bad, b"token_to_genesis")

# Count fits u32 vs buffered path. MOVs between SHR and JNE preserve ZF.
expect(loop, 0x412f042, "movabs rbp, 0x8000000000000000")
expect(loop, 0x412f04c, "mov rcx, rdx")
expect(loop, 0x412f04f, "shr rcx, 0x20")
assert all(i.mnemonic.startswith("mov") for a, i in loop.items() if 0x412f04f < a < 0x412f08e)
expect(loop, 0x412f08e, "jne 0x412f0b3")
expect(loop, 0x412f0ae, "mov r15, rbp")
expect(loop, 0x412f0b3, "mov r15d, 0x80")
expect(loop, 0x412f0f3, "mov qword ptr [rsp + 0x90], r15")
expect(loop, 0x412f217, "mov rsi, qword ptr [rsp + 0x90]")
expect(loop, 0x412f224, "mov r13, qword ptr [rsp + 0xb8]")
expect(loop, 0x412f3eb, "lea rax, [rsp + 0x90]")
expect(loop, 0x412f3f3, "mov qword ptr [rsp + 0xd8], rax")
expect(loop, 0x412f430, "mov r13, qword ptr [rsp + 0xd8]")
for init, arm, site in ((0x412f0ae, 0x412f224, 0x412f372), (0x412f0b3, 0x412f240, 0x412f4fb)):
    path(loop, LOOP, 0x412f04f, init, 0x412f0f3, 0x412f217, arm, site)
print("first nonempty row on success: count>>32 zero -> borrowed, nonzero -> buffered")
