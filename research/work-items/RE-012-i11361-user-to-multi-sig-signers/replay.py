#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: userToMultiSigSigners reads multi_sig_tracker; interpret its #115 JSON writer.

Static reading of the pinned ELF plus the shared offline interpreter. The target is never executed.
Writes observations.txt (anchors) and vectors.tsv (interpreted replies) beside this file.
"""
import pathlib
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

image = X.load_image()
rel = image.relative()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
lines = [f"Linux x86-64 node #115 {X.SHA256}"]


def require(ok, label):
    if not ok:
        raise SystemExit(f"FAILED: {label}")


def ins_at(va):
    off = image.offset(va)
    return next(cs.disasm(image.blob[off:off + 16], va))


def anchor(va, text, note):
    ins = ins_at(va)
    got = f"{ins.mnemonic} {ins.op_str}".strip()
    require(got == text, f"{va:#x}: {got!r} != {text!r}")
    lines.append(f"{va:#x} {ins.bytes.hex()} {got} ; {note}")


def literal(va, size, want):
    data = bytes(image.blob[image.offset(va):image.offset(va) + size])
    require(data == want, f"literal {va:#x}")
    lines.append(f"{va:#x} literal {data.decode()!r}")


lines.append("# FDE extents")
for va in [0x297d240, 0x2979a80, 0x29d47b0, 0x2a4d0e0, 0x2ef76e0, 0x2f19210, 0x2ebe440]:
    start, end = image.exact_fde(va)
    lines.append(f"FDE {start:#x}..{end:#x}")

lines.append("# request arm 29 (userToMultiSigSigners) builds the future")
anchor(0x29768c6, "mov eax, dword ptr [rbx + 0x18]", "user bytes 16..20 of the request")
anchor(0x29768d0, "movdqu xmm0, xmmword ptr [rbx + 8]", "user bytes 0..16")
anchor(0x29768e8, "call 0x297c880", "box the future")
anchor(0x29768f7, "lea rax, [rip + 0x3acc9b2]", "vtable 0x64432b0")
require(rel[0x64432b0 + 24] == 0x297d240, "outer poll slot")
lines.append("reloc 0x64432c8 -> 0x297d240 (outer poll)")
anchor(0x297d2c2, "lea rax, [rip + 0x3ac5517]", "inner vtable 0x64427e0")
require(rel[0x64427e0 + 24] == 0x2979a80, "inner poll slot")
lines.append("reloc 0x64427f8 -> 0x2979a80 (inner poll)")
anchor(0x2979ac4, "add rsi, 0x140", "lock wrapper object")
anchor(0x2979aeb, "call 0x29d47b0", "run the read closure")
anchor(0x29d482a, "call 0x2a4d0e0", "closure, untracked path")
anchor(0x29d4fce, "call 0x2a4d0e0", "closure, tracked path")

lines.append("# closure 0x2a4d0e0: lookup in state +0xb00 -> +0x4b88")
for va, text in [
    (0x2a4d230, "mov r14, qword ptr [rbx + 0xb00]"),
    (0x2a4d237, "mov rbx, qword ptr [r14 + 0x4b88]"),
    (0x2a4d432, "mov rbx, qword ptr [r12 + 0xb00]"),
    (0x2a4d43a, "mov r14, qword ptr [rbx + 0x4b88]"),
]:
    anchor(va, text, "state pointer, then the map discriminant")
anchor(0x2a4d244, "jno 0x2a4d531", "non-sentinel word: two-span ring")
anchor(0x2a4d53d, "call 0x4554610", "ring key search")
anchor(0x2a4d576, "imul rcx, rdx, 0x38", "56-byte ring rows")
anchor(0x2a4d57e, "add r12, 0x18", "value at row +24")
anchor(0x2a4d272, "lea rsi, [rax + 0x168]", "tree keys")
anchor(0x2a4d279, "movzx ecx, word ptr [rax + 0x246]", "tree key count")
anchor(0x2a4d2b9, "mov edx, 0x14", "20-byte memcmp")
anchor(0x2a4d31e, "mov rax, qword ptr [rax + rbp*8 + 0x248]", "tree child")
anchor(0x2a4d636, "cmp qword ptr [r12 + 0x10], 0", "member count of the hit")
anchor(0x2a4d65d, "call 0x245e760", "clone the member set")
anchor(0x2a4d662, "mov rax, qword ptr [r12 + 0x18]", "threshold")
anchor(0x2a4d66c, "mov eax, 1", "Some")
anchor(0x2a4d61e, "xor eax, eax", "miss: None")

lines.append("# the same +0x4b88 is multi_sig_tracker in the wide state serializer")
anchor(0x54822ac, "lea rdx, [r15 + 0x4b88]", "field address")
anchor(0x54822b9, "call 0x5677130", "field writer")
anchor(0x5677141, "lea rsi, [rip - 0x4d4d92d]", "name 0x92981b")
anchor(0x5677148, "mov edx, 0x11", "name length")
literal(0x92981B, 0x11, b"multi_sig_tracker")

lines.append("# reply writer 0x2ef76e0 -> 0x2f19210")
anchor(0x2ef772c, "cmp dword ptr [r15], 1", "Option tag")
anchor(0x2ef773e, "call 0x2f19210", "Some: struct writer")
anchor(0x2ef776f, "mov dword ptr [rbx], 0x6c6c756e", "None: null")
anchor(0x2f19247, "lea rsi, [rip - 0x28d4be5]", "first key 0x644669")
anchor(0x2f19253, "mov edx, 0xf", "first key length")
anchor(0x2f1926c, "add rbx, 0x18", "threshold at +24")
anchor(0x2f19270, "lea rsi, [rip - 0x28d4bff]", "second key 0x644678")
anchor(0x2f1927c, "mov edx, 9", "second key length")
literal(0x644669, 15, b"authorizedUsers")
literal(0x644678, 9, b"threshold")

# Interpret 0x2f19210 on constructed MultiSigSigners values. The set is a BTreeSet<[u8; 20]> with a
# single leaf root: keys at +8 (stride 20) and the u16 count at +0xe6, as for the other Address sets
# (RE-009-i11359-compact-address-sets). A valid tracker value has at most 10 members, which fit in one
# leaf of capacity 11.
REAL = frozenset([0x2ebe440, 0x2ebf720, 0x2ecabd0, 0x2ede1b0, 0x2eabb50, 0x2eac1f0])


def interpret(members, threshold, patches=None):
    m = X.Machine(image, patches)
    mem = m.memory
    cursor = X.HEAP_BASE

    def alloc(n):
        nonlocal cursor
        p = cursor
        cursor += (max(n, 1) + 15) & ~15
        mem.put_bytes(p, bytes(max(n, 1)))
        return p

    vec = alloc(24)
    buf = alloc(4096)
    mem.write(vec, 8, 4096)
    mem.write(vec + 8, 8, buf)
    mem.write(vec + 16, 8, 0)
    ser = alloc(8)
    mem.write(ser, 8, vec)
    node = alloc(0xe8) if members else 0
    for i, key in enumerate(members):
        mem.put_bytes(node + 8 + 20 * i, key)
    if node:
        mem.write(node + 0xe6, 2, len(members))
    value = alloc(32)
    for off, word in [(0, node), (8, 0), (16, len(members)), (24, threshold)]:
        mem.write(value + off, 8, word)
    for slot, target in rel.items():
        if 0x64DF248 <= slot < 0x64EFA20:
            mem.statics[slot] = target

    def memcpy(q):
        mem.copy(q.regs[X.RDI], q.regs[X.RSI], q.regs[X.RDX])
        q.regs[X.RAX] = q.regs[X.RDI]

    mem.statics[0x64DF508] = 0xDEAD1000
    m.slots = {0xDEAD1000: memcpy}
    m.real = REAL
    ret = m.run(0x2F19210, {X.RDI: value, X.RSI: ser})
    require(ret == 0, "writer error")
    require(mem.read(vec, 8) == 4096 and mem.read(vec + 8, 8) == buf, "buffer moved")
    return mem.bytes_at(buf, mem.read(vec + 16, 8)).decode()


def addr(fill):
    return bytes(fill) if isinstance(fill, (list, bytes)) else bytes([fill] * 20)


cases = [
    ([], 0),
    ([], 1),
    ([addr(0x00)], 1),
    ([addr(0xFF)], 1),
    ([addr(list(range(20)))], 1),
    ([addr(0x43), addr(0x44)], 2),
    ([addr(0x7F), addr(0x80)], 1),
    ([addr(0x00), addr(list(range(0xEC, 0x100))), addr(0xFF)], 3),
    ([addr(i * 0x11) for i in range(10)], 10),
    ([addr(i) for i in range(1, 11)], 1),
    ([addr(0x12)], 0),
    ([addr(0x12)], 2**63),
    ([addr(0x12)], 2**64 - 1),
    ([addr(0x31), addr(0x32)], 2),
]
rows = []
for members, threshold in cases:
    require(members == sorted(members), "leaf keys must be in set order")
    reply = interpret(members, threshold)
    rows.append(f"{','.join(k.hex() for k in members) or '-'}\t{threshold}\t{reply}")
lines.append(f"# interpreted 0x2f19210 on {len(cases)} values; instructions in REAL: "
             + " ".join(hex(a) for a in sorted(REAL)))
lines.extend(rows[i] for i in (0, 5))

# Corruption controls: each patched target byte must change some interpreted reply or halt.
mutants = [
    (0x2F19233, 0x7B, 0x7C),  # '{'
    (0x2F19254, 0x0F, 0x0E),  # first key length
    (0x2F1926F, 0x18, 0x10),  # threshold offset
    (0x2F1927D, 0x09, 0x08),  # second key length
    (0x2F192B6, 0x7D, 0x7E),  # '}'
    (0x2EBE49B, 0x22, 0x27),  # '"' before the first key
    (0x2EBE4DE, 0x3A, 0x3D),  # ':' after the first key
    (0x2ECA48B, 0x5B, 0x28),  # '['
    (0x2ECA71E, 0x2C, 0x3B),  # ',' between members
    (0x2ECA542, 0x5D, 0x29),  # ']'
    (0x2ECA7B7, 0x5D, 0x29),  # ']'
    (0x2EBF758, 0x2C, 0x3B),  # ',' before the second field
    (0x2EBF7C1, 0x3A, 0x3D),  # ':' after the second key
]
for va, old, new in mutants:
    require(image.blob[image.offset(va)] == old, f"mutant byte {va:#x}")
    killed = False
    for (members, threshold), row in zip(cases, rows):
        try:
            got = interpret(members, threshold, {va: new})
        except (X.Halt, SystemExit, UnicodeDecodeError):
            killed = True
            break
        if got != row.split("\t")[2]:
            killed = True
            break
    require(killed, f"mutant {va:#x} survived")
    lines.append(f"mutant {va:#x} {old:#04x}->{new:#04x} rejected")

(HERE / "vectors.tsv").write_text("members\tthreshold\treply\n" + "\n".join(rows) + "\n", encoding="utf-8")
print("\n".join(lines))
