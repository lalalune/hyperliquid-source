# SPDX-License-Identifier: MIT
"""Check #115's selected Time readers and the decoded-to-compact deadline copy."""
from bisect import bisect_left
import hashlib
from pathlib import Path
from struct import unpack_from
import sys

import capstone

sys.path.insert(0, "tools")
from abci_binary_context115 import classify_context
from elf_index import sections
from fde_extents import parse_cie

if not __debug__:
    raise SystemExit("assertions required")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == TARGET
print("Linux x86-64 #115", TARGET)
elf_sections = sections(data)
sec = {s["name"]: s for s in elf_sections}
header = sec[".eh_frame_hdr"]["offset"]
frame = sec[".eh_frame"]
text = sec[".text"]
assert header == sec[".eh_frame_hdr"]["address"]
assert frame["offset"] == frame["address"]
assert data[header:header+4] == bytes.fromhex("011b033b")
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def u32(at):
    return unpack_from("<I", data, at)[0]


def i32(at):
    return unpack_from("<i", data, at)[0]


def read(va, size):
    where = [s["offset"] + va - s["address"] for s in elf_sections
             if s["type"] != 8 and s["address"] <= va
             and va + size <= s["address"] + s["size"]]
    assert len(where) == 1
    return data[where[0]:where[0]+size]


def target(table, index):
    return table + unpack_from("<i", read(table + index * 4, 4))[0]


def trace(start, windows):
    # Same pcrel FDE profile as RE-012-node115-i11361-status-clocks.
    row = bisect_left(range(u32(header+8)), start,
                      key=lambda n: header + i32(header+12+n*8))
    at = header + 12 + row * 8
    assert header + i32(at) == start
    fde = header + i32(at+4)
    cie = fde + 4 - u32(fde+4)
    assert frame["offset"] <= cie < fde < frame["offset"] + frame["size"]
    assert parse_cie(data, cie, cie+8, cie+4+u32(cie), 0, 0)["fde_encoding"] == 0x1b
    assert fde + 8 + i32(fde+8) == start
    end = start + i32(fde+12)
    assert text["address"] <= start < end <= text["address"] + text["size"]
    body = read(start, end-start)
    print(f"FDE {fde:#x} {start:#x}..{end:#x}", hashlib.sha256(body).hexdigest())
    ranges = [tuple(int(word, 16) for word in part.split("-")) for part in windows.split()]
    for va, size, op, args in md.disasm_lite(body, start):
        if any(r[0] <= va <= r[-1] for r in ranges):
            raw = body[va-start:va-start+size]
            code[va] = next(md.disasm(raw, va))
            print(f"{va:#x} {raw.hex():<22} {op} {args}".rstrip())
    assert all(va in code and start <= va < end for r in ranges for va in r)


code = {}
trace(0x30d1c60, "30d23a6 30d2be9 30d24f5-30d252d 30d2ee7 30d31fe-30d3219 30d38aa")
trace(0x3d4f3c0, "3d4f3c0-3d4f3cc")
trace(0x2f6ca60, "2f6ca8b-2f6ca9c")
trace(0x2fd7260, "2fd72cb 2fd7f0b-2fd7f5b 2fe4c55-2fe4c65 2fe4e80-2fe4ecd")
trace(0x32caf70, "32cb0cc-32cb0e1 32cb109-32cb10d 32cb221-32cb236 32cb260 32cb797-32cb7ac")
trace(0x3c2e860, "3c2e8a7-3c2e8aa 3c2efff-3c2f00a 3c2f075-3c2f0a5 3c2f22e-3c2f243")
trace(0x5480950, "5481032-548104b")


def ref(va):
    ins = code[va]
    assert "rip" in ins.op_str
    return va + ins.size + ins.disp


def check(rows):
    for va, expected in rows.items():
        ins = code[va]
        assert ins.mnemonic + " " + ins.op_str == expected, hex(va)


for name, index, arm in [(b"height", 2, 0x30d23a6), (b"time", 5, 0x30d24f5),
                         (b"prev_time", 6, 0x30d253a)]:
    assert classify_context(data, elf_sections, name) == index
    assert target(0x68ac4c, index) == arm
assert target(0x655820, 16) == 0x2fd7f0b
assert ref(0x30d2be9) == 0x64e2580
assert ref(0x3d4f3c0) == ref(0x2f6ca8b) == ref(0x2fd7f19) == 0x459f78
assert read(0x459f78, 4) == b"Time"
assert read(ref(0x5481039), 20) == b"post_only_until_time"
assert ref(0x32cb236) == ref(0x32cb7ac) == 0x64df508
check({
    0x30d250b: "call 0x3d4f3c0", 0x30d38aa: "call 0x3d4f3c0",
    0x3d4f3cc: "jmp 0x2f6ca60", 0x2f6ca9c: "call 0x2f6fa30",
    0x2fd7f30: "call 0x2f6fa30", 0x2fd7f3d: "cmp al, 9",
    0x2fd7f45: "mov eax, dword ptr [rsp + 0xb3c]",
    0x2fd7f4c: "mov dword ptr [rsp + 0xc0], eax",
    0x2fd7f53: "mov rax, qword ptr [rsp + 0xb40]",
    0x2fd7f5b: "mov qword ptr [rsp + 0x4b8], rax",
    0x2fe4e9c: "mov eax, dword ptr [rsp + 0xc0]",
    0x2fe4ea3: "mov dword ptr [rbx + 0x2774], eax",
    0x2fe4ea9: "mov rax, qword ptr [rsp + 0x4b8]",
    0x2fe4eb1: "mov qword ptr [rbx + 0x2778], rax",
    0x32cb0cc: "lea rdi, [rsp + 0x4060]", 0x32cb0dc: "call 0x2fd7260",
    0x32cb221: "lea rsi, [rsp + 0x4088]", 0x32cb229: "lea rdi, [rsp + 0x9820]",
    0x32cb231: "mov edx, 0x2780", 0x32cb79f: "lea rsi, [rsp + 0x97f8]",
    0x32cb7a7: "mov edx, 0x27a8",
    0x3c2e8a7: "mov r14, rsi", 0x3c2e8aa: "mov rbx, rdi",
    0x3c2efff: "mov edx, 0xba0", 0x3c2f004: "mov rdi, rbx",
    0x3c2f007: "mov rsi, r14", 0x3c2f00a: "call r13",
    0x3c2f090: "mov rax, qword ptr [r14 + 0x2774]",
    0x3c2f097: "mov qword ptr [rbx + 0x4294], rax",
    0x3c2f09e: "mov eax, dword ptr [r14 + 0x277c]",
    0x3c2f0a5: "mov dword ptr [rbx + 0x429c], eax",
    0x5481032: "lea r8, [r15 + 0x4294]", 0x5481043: "mov ecx, 0x14",
    0x548104b: "call 0x5676bd0",
})


def placement(ops):
    # Verify continuity for the selected 4+8 stores followed by 8+4 copies.
    assert ops[0x30d31fe].disp == 0x60 and ops[0x30d3209].disp == 0x64
    src = ops[0x2fe4ea3].disp
    assert src + 4 == ops[0x2fe4eb1].disp
    left = ops[0x32cb221].disp - ops[0x32cb0cc].disp
    right = ops[0x32cb229].disp - ops[0x32cb79f].disp
    assert left == right == 0x28
    assert left <= src < src + 12 <= left + 0x2780 == 0x27a8
    assert src == ops[0x3c2f090].disp == ops[0x3c2f09e].disp - 8
    dst = ops[0x3c2f097].disp
    assert dst == ops[0x3c2f0a5].disp - 8 == ops[0x5481032].disp
    assert (src, dst) == (0x2774, 0x4294)


placement(code)
for va in (0x30d31fe, 0x2fe4ea3, 0x2fe4eb1, 0x32cb221, 0x32cb229,
           0x3c2f090, 0x3c2f097, 0x3c2f09e, 0x3c2f0a5, 0x5481032):
    raw = bytearray(code[va].bytes)
    raw[code[va].disp_offset] ^= 4
    changed = next(md.disasm(raw, va))
    try:
        placement({**code, va: changed})
    except AssertionError:
        continue
    raise ValueError(f"undetected displacement change at {va:#x}")
print("PASS", len(code), "instructions, 10/10 displacement controls")
