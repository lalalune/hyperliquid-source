"""Static Linux x86-64 #115, linked VAs. Run via replay.sh."""
import hashlib
import struct
import sys
from collections import Counter
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
target = Path("artifacts/node/115/hl-node")
sha = hashlib.sha256(target.read_bytes()).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-010 #3914 nested-l1-shared-023", sha, "capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
with target.open("rb") as f:
    elf = ELFFile(f)
    eh = elf.get_section_by_name(".eh_frame")
    frame = eh.data()
    text = elf.get_section_by_name(".text")
    for start, end, record in [
        (0x3c48b40, 0x3c49212, 0x1244670),
        (0x38d2ce0, 0x38d2ee5, 0x121e96c),
        (0x41d4b30, 0x41d4c61, 0x12966c0),
        (0x3c453f0, 0x3c45544, 0xe53c54),
        (0x5cda910, 0x5cdad3a, 0xfe55a4),
        (0x5cdad40, 0x5cdb03d, 0xfe55f0),
        (0x5cda380, 0x5cda902, 0xfe5558),
    ]:
        off = record - eh["sh_addr"]
        size, back, rel, length = struct.unpack_from("<IIiI", frame, off)
        cie = off + 4 - back
        assert frame[cie+4:cie+8] == bytes(4)
        assert (cie + eh["sh_addr"], frame[cie+16]) == (0xca6ed8, 27) or (
            cie + eh["sh_addr"] == 0x103d604 and frame[cie+24] == 27)
        assert record + 8 + rel == start and start + length == end
        f.seek(text["sh_offset"] + start - text["sh_addr"])
        body = {i.address: i for i in md.disasm(f.read(length), start)}
        assert sum(i.size for i in body.values()) == length
        jumps = [i.operands[0].imm for i in body.values()
                 if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM]
        assert all(t in body for t in jumps if start <= t < end)
        ins.update(body)
        print(f"FDE {record:x} [{start:x},{end:x}) decoded={len(body)} branches={len(jumps)}")
    slots = {r["r_offset"]: r["r_addend"] for r in
             elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 8}
    for pc, msg in [(0x3c48c63, b"szDecimals too large"),
                    (0x3c48c88, b"weiDecimals must be at least szDecimals + 5"),
                    (0x3c48d07, b"unexpected second token")]:
        i = ins[pc]
        va = pc + i.size + i.disp
        f.seek(next(elf.address_offsets(va)))
        assert f.read(len(msg)) == msg
        print(f"{pc:x} -> {va:x}", msg.decode())


def check(i, expected):
    actual = i.mnemonic + " " + i.op_str
    assert actual == expected, f"{i.address:x} {actual} expected {expected}"


def sequence(pc, expected):
    for line in expected.splitlines():
        i = ins[pc]
        check(i, line)
        pc += i.size


sequence(0x3c48c4c, """mov rsi, qword ptr [r14 + 0x28]
test rsi, rsi
je 0x3c48ca0
movzx eax, byte ptr [rsp + 0x28]
cmp al, 5
jbe 0x3c48c7b""")
sequence(0x3c48c7b, """add al, 5
cmp byte ptr [rsp + 0x29], al
jae 0x3c48ca0""")
sequence(0x3c48ca0, """mov rax, qword ptr [rsp + 0x18]
mov rdx, qword ptr [rsp + 0x20]
cmp rdx, 4
jne 0x3c48cdb
cmp dword ptr [rax], 0x45505948
sete cl
test cl, bpl
je 0x3c48cdd""")
sequence(0x3c48cdd, """add r12, 0x5d
test rsi, rsi
je 0x3c48d1f
cmp rsi, 1
jne 0x3c48db1
cmp rdx, 4
jne 0x3c48d02
cmp dword ptr [rax], 0x52525550
je 0x3c48ec1""")
sequence(0x3c48ec1, """mov rdx, qword ptr [r14 + 0x28]
cmp byte ptr [r14 + 0x358], 0
jne 0x3c48f23""")
sequence(0x3c48f23, """cmp rdx, 0x1869e
jbe 0x3c48f70""")
sequence(0x3c48f70, """lea rax, [rsp + 0x10]
mov qword ptr [rsp + 0x60], rax
mov qword ptr [rsp + 8], rdx
mov qword ptr [rsp + 0x68], rdx
lea rdi, [rsp + 0xa0]
lea rsi, [rsp + 0x60]
call 0x38d2ce0
movdqu xmm0, xmmword ptr [rsp + 0xa0]""")
sequence(0x38d2dad, """mov qword ptr [rsp + 0xf0], 0x88
mov word ptr [rsp + 0xf8], 1
lea rdi, [rsp + 0x20]
mov rsi, r15""")
sequence(0x38d2def, """mov edx, 0x20
mov rdi, r12""")
for pc, op in {
    0x38d2d1c: "call 0x41d4b30", 0x41d4baf: "call 0x3c453f0",
    0x41d4bc9: "call 0x41d2670", 0x5cda92b: "je 0x5cda95a",
    0x5cda974: "jae 0x5cda9c5", 0x5cda9b2: "jae 0x5cdac14",
    0x5cdacb4: "mov qword ptr [rbx + 0xc8], r15",
    0x5cdad73: "jne 0x5cdadb5", 0x5cdade7: "xor byte ptr [rsp + rax + 8], cl",
    0x5cdae0a: "xor byte ptr [rsp + rdi + 8], 0x80",
    0x5cdae0f: "lea rdi, [rsp + 8]", 0x5cdae36: "jae 0x5cdae53",
    0x5cdae41: "jmp 0x5cdaefc",
}.items():
    check(ins[pc], op)
for pc, dest in [(0x38d2dcb, 0x5cda910), (0x38d2df7, 0x5cdad40),
                 (0x5cda937, 0x5cda380), (0x5cda9d3, 0x5cda380),
                 (0x5cdae14, 0x5cda380), (0x5cdae79, 0x5cda380)]:
    i = ins[pc]
    assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
    slot = pc + i.size + i.disp
    assert slots[slot] == dest
    print(f"{pc:x} -> RELATIVE {slot:x} -> {dest:x}")

for pc, expected in [(0x3c48cf6, "cmp dword ptr [rax], 0x52525550"),
                     (0x3c48c81, "jae 0x3c48ca0")]:
    raw = bytearray(ins[pc].bytes)
    raw[-1] ^= 1
    altered = next(md.disasm(bytes(raw), pc))
    try:
        check(altered, expected)
    except AssertionError as err:
        print("rejected", err)
    else:
        raise RuntimeError("corruption accepted")

results = Path(sys.argv[1]).read_bytes()
pairs = {}
for line in results.decode().splitlines():
    s, w, length, token = line.split()
    pairs[int(s), int(w)] = int(length), token
assert len(pairs) == len(results.splitlines())
limit = ins[0x3c48c5a].operands[1].imm
delta = ins[0x3c48c7b].operands[1].imm
assert set(pairs) == {(s, w) for s in range(limit+1) for w in range(s+delta, 256)}
assert all(n == 38 + (w >= 128) for (_, w), (n, _) in pairs.items())
print("decimal pairs", len(pairs), "lengths", sorted(Counter(n for n, _ in pairs.values()).items()))
for key in [(0, 5), (5, 127), (5, 128), (5, 255)]:
    print(key, pairs[key])
print("Rust rows sha256", hashlib.sha256(results).hexdigest())


def path(start, stop, taken):
    """Follow selected static branch edges, treating calls as returning."""
    pending = Counter(taken)
    calls = []
    pc = start
    for _ in range(250):
        if pc == stop:
            assert not +pending
            return calls
        i = ins[pc]
        if i.mnemonic == "call":
            calls.append(pc)
        assert not i.group(cs.CS_GRP_RET)
        if i.group(cs.CS_GRP_JUMP) and (i.mnemonic == "jmp" or pending[pc]):
            if i.mnemonic != "jmp":
                pending[pc] -= 1
            pc = i.operands[0].imm
        else:
            pc += i.size
    raise AssertionError("path did not converge")


assert path(0x3c48c4c, 0x3c48f96, [
    0x3c48c5c, 0x3c48c81, 0x3c48cbc, 0x3c48cfc, 0x3c48ecd, 0x3c48f2a
]) == [0x3c48f91]
assert path(0x38d2ce0, 0x38d2dfd, []) == [
    0x38d2d1c, 0x38d2dcb, 0x38d2de6, 0x38d2df7]
for pc, op in {
    0x5cdac14: "cmp r15, 0x20", 0x5cdac40: "xorps xmm2, xmm0",
    0x5cdac47: "xorps xmm0, xmm1", 0x5cdac53: "add rsi, 0x20",
    0x5cdac61: "test r15b, 0x1c", 0x5cdac84: "xor dword ptr [rcx + r8], r9d",
    0x5cdac88: "add r8, 4", 0x5cdaca5: "xor byte ptr [rdx + rax], r8b",
    0x5cdaca9: "inc rax",
}.items():
    check(ins[pc], op)
for n in sorted({n for n, _ in pairs.values()}):
    assert path(0x5cda910, 0x5cdacc9,
                [0x5cda92b, 0x5cda9b2, 0x5cdac18] + [0x5cdacaf] * (n % 4 - 1)) == []
    assert path(0x5cdad40, 0x5cdaefc, [0x5cdad73]) == [0x5cdad65, 0x5cdae14]
    print(f"{n} bytes: 32+4+{n%4}, delimiter lane {n//8} shift {8*(n%8)}, final bit lane 16, permutation at 5cdae14")
