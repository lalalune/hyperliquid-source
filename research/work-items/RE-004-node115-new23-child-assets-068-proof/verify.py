# SPDX-License-Identifier: MIT
"""Offline node 115 TokenGenesis field and iterator binding. Run at repo root."""
import hashlib
import json
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run without -O")
sha = lambda b: hashlib.sha256(b).hexdigest()
root = Path("research/work-items")
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(target.read_bytes()) == digest
print("node115", digest)
with target.open("rb") as f:
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64"
    sections = {}
    for name in (".text", ".rodata", ".eh_frame"):
        sec = elf.get_section_by_name(name)
        sections[name] = sec["sh_addr"], sec.data()


def read(a, n, section=".text"):
    base, data = sections[section]
    i = a - base
    assert 0 <= i <= len(data) - n
    return data[i:i+n]


parent, wrapper, loop, tree, key, value = (
    0x22e6790, 0x2d56030, 0x2216e70, 0x2385d50, 0x2296160, 0x2759150)
peer = 0x2758bb0
starts = {parent, wrapper, loop, tree, key, value, peer, 0x25e8750, 0x25e9f10}
rows = {r["start"]: r for r in json.loads(Path("research/catalogue/byte-coverage.json")
        .read_bytes())["windows"] if r["start"] in starts}
assert rows[value]["id"] == "node115-assets-tokgen-2759150"
assert rows[loop]["id"] == "node115-l1seq-2216e70"
assert "write_str" in rows[0x25e8750]["label"] and "write_uint" in rows[0x25e9f10]["label"]
fde = {}
with open("work/index/node-115-fde.tsv") as index:
    next(index)
    for line in index:
        s, e, size, section, va, cie, *_ = line.split()
        a = int(s, 16)
        if a in starts or int(size) == 1083:
            p = int(va, 16)
            back, delta, length = struct.unpack("<IiI", read(p+4, 12, ".eh_frame"))
            assert p+4-back == int(cie, 16) and p+8+delta == a
            assert length == int(size) == int(e, 16)-a and section == ".text"
            fde[a] = length

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
for a in sorted(starts):
    body = read(a, fde[a])
    assert sha(body) == rows[a]["target_body_sha256"]
    code = list(md.disasm(body, a))
    assert sum(i.size for i in code) == len(body)
    ins.update((i.address, i) for i in code)
print("FDEs", " ".join(f"{a:x}/{fde[a]}" for a in sorted(starts)))


def op(pc, expected):
    i = ins[pc]
    actual = i.mnemonic + " " + i.op_str
    assert actual == expected, (hex(pc), actual, expected)


def edge(pc, dest):
    op(pc, f"call {dest:#x}")


def reachable(start, stop, avoid=()):
    todo, seen = [start], set(avoid)
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        if pc == stop:
            return True
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp", "ud2"):
            todo.append(pc+i.size)
    return False


# Resolve the child independently of the incoming call, masking only ELF fields.
src = root / "RE-004-i3916-assets-token-genesis-ser-mod"
r, = json.loads((src/"records.json").read_bytes())["records"]
built = (src/"bodies.bin").read_bytes()
assert sha(built) == r["source_body_sha256"] and len(built) == 1083
mask = set()
for field in r["relocations"]:
    assert field["kind"] in (2, 4) and field["width"] == 4 and field["addend"] == -4
    mask.update(range(field["offset"], field["offset"]+4))


def mismatch(a):
    return [i for i, (x, y) in enumerate(zip(built, read(a, len(built))))
            if x != y and i not in mask]


candidates = [a for a in fde if fde[a] == len(built)]
assert [a for a in candidates if not mismatch(a)] == [value]
assert len(mask) == 44 and len(mismatch(0x3bfdb40)) == 4
print("child", len(candidates), "same-size FDEs, unique outside 44 bytes", hex(value),
      "twin differences", mismatch(0x3bfdb40))

# Independent field identity from the outer writer.
op(0x22e67a0, "mov r14, rsi")
op(0x22e69e1, "cmp byte ptr [r15 + 0xb], 1")
op(0x22e69e6, "jne 0x22e6a06")
lea = ins[0x22e69e8]
assert lea.mnemonic == "lea" and lea.op_str.startswith("rsi, [rip ")
literal = lea.address + lea.size + lea.disp
op(0x22e69ef, "mov edx, 0x10")
name = read(literal, ins[0x22e69ef].operands[1].imm, ".rodata")
assert name == b"token_to_genesis"
edge(0x22e69f7, 0x25e8750)
op(0x22e6a06, "lea rsi, [r14 + 0x4f0]")
edge(0x22e6a13, wrapper)
op(0x2d560fd, "lea rax, [rsp + 8]")
op(0x2d56108, "mov rdx, rax")
edge(0x2d5610b, loop)
assert reachable(parent, 0x22e69e8) and reachable(0x22e69e8, 0x22e6a13)
assert reachable(wrapper, 0x2d5610b)
print(name.decode(), hex(literal), "+0x4f0 -> 2d56030 -> 2216e70")

# Both iterator forms feed the same key and value registers.
op(0x221704f, "lea rax, [rbx + 0x60]")
op(0x221705b, "lea r12, [rbx + 8]")
edge(0x2217083, tree)
op(0x2217088, "mov rbx, rax")
op(0x221708b, "mov r12, rdx")
op(0x2385f11, "lea rax, [rdx + rcx*8]")
op(0x2385f15, "add rax, 8")
op(0x2385f19, "imul rcx, rcx, 0x58")
op(0x2385f1d, "add rdx, rcx")
op(0x2385f20, "add rdx, 0x60")
assert reachable(tree, 0x2385f11)
for path in (0x221704f, 0x2217083):
    assert reachable(loop, path) and reachable(path, 0x2217097)
print("ring stride=96 K+0 V+8; tree K=8+8i V=96+88i")

# Exact-size versus buffered sequence. Intervening MOVs preserve SHR's ZF.
op(0x2216ebf, "mov rdx, qword ptr [rax + 0x40]")
op(0x2216ecd, "mov rcx, rdx")
op(0x2216ed0, "shr rcx, 0x20")
assert all(i.mnemonic.startswith("mov") for a, i in ins.items() if 0x2216ed4 <= a < 0x2216f0f)
op(0x2216f0f, "jne 0x2216f34")
op(0x2216ec3, "movabs rbp, 0x8000000000000000")
op(0x2216f2f, "mov r15, rbp")
op(0x2216f34, "mov r15d, 0x80")
op(0x2216f74, "mov qword ptr [rsp + 0x90], r15")
op(0x2217097, "mov rsi, qword ptr [rsp + 0x90]")
op(0x221709f, "cmp rsi, rbp")
op(0x22170a2, "jne 0x22170c0")
edge(0x22171f2, peer)
op(0x2217239, "mov byte ptr [rcx + rax], 0x92")
op(0x2217291, "mov rdx, rbx")
edge(0x2217294, key)
op(0x229622f, "mov rdx, qword ptr [rdx]")
edge(0x2296238, 0x25e9f10)
op(0x22172a2, "jne 0x22173b0")
op(0x22172b0, "mov r13, qword ptr [rsp + 0xd8]")
op(0x22172bb, "je 0x2217372")
op(0x2217375, "mov rsi, r12")
op(0x2217378, "mov rdx, r13")
edge(0x221737b, value)
for first, last, other in [(0x22170a4, 0x22171f2, 0x221737b),
                           (0x22170c0, 0x221737b, 0x22171f2)]:
    assert reachable(first, last, [0x2217097])
    assert not reachable(first, other, [0x2217097])
assert not reachable(0x22170c0, 0x221737b, [0x2217294, 0x2217097])
print("first row length <= u32::MAX -> 2758bb0; above -> 2296160 then 2759150")

# Compare with the existing partially placed collector without modifying it.
seq = root / "RE-002-i3929-l1map-rmp-sequences"
rec = next(x for x in json.loads((seq/"records.json").read_bytes())["records"]
           if x["start"] == loop)
off = rec["source_offset"]
prior = (seq/"placed.bin").read_bytes()[off:off+fde[loop]]
assert sha(prior) == rec["source_body_sha256"]
raw = read(loop, fde[loop])
diff = [i for i, (a, b) in enumerate(zip(prior, raw)) if a != b]
# The compact catalogue omits this vector. Keep the complete list from 7d2f6c337ac8.
assert sha(prior) == (
    "8fcd2d773a865e82793ec91863d3134919cbc74a88f5257a6192d14faacfad1d")
assert diff == [
    532, 533, 534, 708, 709, 710, 899, 900, 901, 1061, 1062, 1063, 1292, 1293, 1294]
assert len(diff) == rows[loop]["bytes"] - rows[loop]["raw_equal_bytes"] == 15
if "raw_difference_offsets" in rows[loop]:
    assert diff == rows[loop]["raw_difference_offsets"]
for field in rec["relocations"]:
    i = field["offset"]
    assert field["type"] == 4 and field["width"] == 4 and field["addend"] == -4
    assert ins[loop+i-1].mnemonic == "call"
    print(f"+{i:#05x}", prior[i:i+4].hex(), raw[i:i+4].hex(), ins[loop+i-1].op_str)


def bind(code):
    pc = 0x221737b
    call = next(md.disasm(code[pc-loop:], pc))
    assert call.mnemonic == "call" and call.operands[0].imm == value, "wrong writer"


bind(raw)
bad = bytearray(raw)
bad[1292] ^= 1
try:
    bind(bad)
except AssertionError as e:
    assert str(e) == "wrong writer"
    print("PASS rejected corrupt buffered rel32 +0x50c within prior mask")
else:
    raise AssertionError("accepted corrupt value edge")

# Search only for relative calls to the three chain entries. Check each
# candidate against the instruction boundaries already decoded above.
base, text = sections[".text"]
wanted = {wrapper: [], loop: [], value: []}
i = text.find(b"\xe8")
while 0 <= i <= len(text)-5:
    dest = base+i+5+struct.unpack_from("<i", text, i+1)[0]
    if dest in wanted:
        edge(base+i, dest)
        wanted[dest].append(base+i)
    i = text.find(b"\xe8", i+1)
assert wanted == {wrapper: [0x22e6a13], loop: [0x2d5610b], value: [0x221737b]}
print("unique direct E8 sites", " ".join(hex(v[0]) for v in wanted.values()))

# Child object symbol evidence for the two maps and trailing set.
op(0x2759161, "mov r14, rsi")
op(0x2759315, "mov rax, qword ptr [r14 + 0x20]")
op(0x27593e0, "add r14, 0x40")
op(0x2759444, "mov rdx, r14")
for n, types, callee in [(0, ("4User", "3Wei"), 0x2268590),
                         (2, ("5Token", "3Wei"), 0x22384b0),
                         (3, ("8BTreeSet", "4User"), 0x2228ba0)]:
    rel = r["relocations"][n]
    assert all(t in rel["symbol"] for t in ("11collect_seq", *types))
    edge(value + rel["offset"] - 1, callee)
print("value-relative groups 0/32/64 -> ring row 8/40/72; end 96")
