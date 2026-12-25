"""Static ELF checks for both #115 funding collection loops. Run from repo root."""
import platform
import struct
import sys
from hashlib import sha256
from pathlib import Path

import capstone as cs

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records

if not __debug__:
    raise SystemExit("run without -O")
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "Python", platform.python_version(), "Capstone", cs.__version__)
sections, _ = unwind_index(data)
_, entries = eh_frame_records(data, sections)
for start, end in [(0x54a9c70, 0x54b66a2), (0x54b66b0, 0x54c2ae8),
                   (0x44d8590, 0x44d8a0f), (0x4dcf640, 0x4dcfa82)]:
    assert [e["end"] for e in entries if e["start"] == start] == [end]
    print(f"FDE {start:x}..{end:x}")
sections = {s["name"]: s for s in sections}
rel = sections[".rela.dyn"]
raw = data[rel["offset"]:rel["offset"] + rel["size"]]
assert [r for r in struct.iter_unpack("<QQq", raw) if r[0] == 0x64e7898] == [
    (0x64e7898, 8, 0x44d8590)]
print("RELATIVE 64e7898 -> 44d8590")
text = sections[".text"]
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def check(buf, start, inner, exits, show=False):
    stop = start + len(buf)
    rows = {i.address: i for i in decoder.disasm(bytes(buf), start)}
    assert sum(i.size for i in rows.values()) == len(buf)
    # Follow both outcomes of conditional branches. Calls assumed to return.
    pending, seen, outside = [start], set(), set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        if not start <= pc < stop:
            outside.add(pc)
            continue
        assert pc in rows
        seen.add(pc)
        ins = rows[pc]
        if ins.group(cs.CS_GRP_JUMP):
            assert ins.operands[0].type == cs.x86.X86_OP_IMM
            pending.append(ins.operands[0].imm)
        if ins.mnemonic != "jmp":
            pending.append(pc + ins.size)
    assert outside == {stop, *exits}
    assert all(i.mnemonic.endswith("nop") for a, i in rows.items() if a not in seen)

    def require(pc, expected):
        ins = rows[pc]
        assert f"{ins.mnemonic} {ins.op_str}" == expected, hex(pc)

    require(start + 14, f"je {start + 60:#x}")
    require(start + 56, "cmovb rcx, rax")
    require(inner - 0x5a, "imul rcx, rax, 0x510")
    require(inner - 0x53, "shl rax, 9")
    require(inner - 0x46, "mov rbp, qword ptr [rdx + rcx + 0x10]")
    require(inner - 0x38, "add r12, 0x18")
    require(inner - 0x34, "xor r13d, r13d")
    require(inner - 0x16, "inc r13")
    require(inner - 5, "call 0x4dcf640")
    require(inner, "cmp r13, rbp")
    require(inner + 3, f"je {inner - 0x76:#x}")
    require(inner + 5, "mov eax, 0x2710")
    require(inner + 10, "mul qword ptr [r15 + 0x50]")
    require(inner + 14, f"jo {exits[0]:#x}")
    require(inner + 23, "add rbx, r13")
    require(inner + 26, f"jb {exits[1]:#x}")
    site = rows[inner + 38]
    assert site.mnemonic == "call" and site.operands[0].mem.base == cs.x86.X86_REG_RIP
    assert site.address + site.size + site.disp == 0x64e7898
    require(inner + 50, "cmp rax, 1")
    require(inner + 56, "xorpd xmm0, xmm0")
    require(inner + 66, "cmp rbx, 0x270f")
    require(inner + 75, "mov rax, qword ptr [r15 + 0x4c8]")
    require(inner - 39, "mov qword ptr [rax + r14*8], rbx")
    for offset, op in [(54, "je"), (73, "ja"), (159, "je")]:
        require(inner + offset, f"{op} {inner - 22:#x}")
    if show:
        print(f"{start:x}..{stop:x} reachable={len(seen)} exits={sorted(map(hex, outside))}")
        for a, i in rows.items():
            if a in seen:
                print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


for start, inner, stop, exits in [
    (0x54a9f44, 0x54aa036, 0x54aa129, (0x54b3009, 0x54b301b)),
    (0x54b6978, 0x54b6a76, 0x54b6b69, (0x54b960b, 0x54b961d)),
]:
    offset = start - text["address"] + text["offset"]
    buf = data[offset:offset + stop - start]
    check(buf, start, inner, exits, True)
    # Mutate only local bytes, bypassing ELF authentication. Same widths and CFG.
    for pc, delta in [(start + 56, 2), (inner + 5, 1), (inner + 66, 3)]:
        changed = bytearray(buf)
        changed[pc - start + delta] ^= 1
        try:
            check(changed, start, inner, exits)
        except AssertionError as err:
            assert str(err) == hex(pc)
            print(f"rejected local mutation {pc:x}+{delta}")
        else:
            raise AssertionError("accepted corrupt instruction")
