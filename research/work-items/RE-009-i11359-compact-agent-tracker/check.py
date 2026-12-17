#!/usr/bin/env python3
"""Static checks of the #115 slot 3 visitor and its nested descriptors."""
from pathlib import Path
import json
import sys

if not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[3]
TRAVERSAL = ROOT / "research/work-items/RE-009-node115-tracker-map-traversal"
sys.path[:0] = [str(TRAVERSAL), str(ROOT / "tools")]
from verify import Image, text
from freeze_snapshot_115 import read_va, relative_relocations
from abci_hash_slots_115 import bind

image = Image()
image.md.detail = True
row = bind(image.data)["slots"][3]
assert int(row["box_field"], 16) == 0x3af0
assert int(row["method_0"], 16) == 0x3d25960
print("slot 3 at +0x3af0, visitor 0x3d25960")
rel = relative_relocations(image.data)
for desc, size, method in [
    (0x6478ac0, 72, 0x46a4670),
    (0x6478ae8, 72, 0x46a39a0),
    (0x6478b10, 72, 0x46a3710),
    (0x6478b38, 72, 0x46a2510),
    (0x6478b60, 72, 0x46a27a0),
    (0x648f6f8, 20, 0x41f8050),
    (0x648f900, 20, 0x150d9e0),
    (0x648f680, 8, 0x14199b0),
    (0x6493430, 32, 0x3d22310),
    (0x64932f0, 24, 0x3d68850),
    (0x6493200, 32, 0x43043d0),
    (0x6493228, 24, 0x4511660),
    (0x64787f8, 12, 0x4513370),
    (0x6477bd8, 20, 0x150d9e0),
    (0x647a1c8, 56, 0x3d24c20),
    (0x6479f20, 8, 0x14199b0),
    (0x6474268, 24, 0x141b610),
    (0x648e2b8, 8, 0x44e99f0),
    (0x648e1f0, 8, 0x14199b0),
    (0x648e4c0, 32, 0x41d6740),
    (0x64829e0, 20, 0x150d9e0),
    (0x6482708, 12, 0x3d5e950),
    (0x648e7b0, 12, 0x3d5e950),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x64df600: 0x141b9b0,
    0x64df530: 0x14199b0,
    0x64df5a0: 0x141b1e0,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x4511660: {
        0x4511671: "mov r13, qword ptr [rdi + 0x10]",
        0x4511703: "mov rbp, qword ptr [rdi + 8]",
        0x4511745: "@648e4c0",
        0x4511777: "movzx eax, word ptr [r13 + 0x16a]",
        0x4511850: "mov rbx, qword ptr [r13 + 0x160]",
        0x4511863: "movzx r14d, word ptr [r13 + 0x168]",
        0x4511984: "@648e1f0",
        0x451172e: "shl r14, 5",
        0x45117c0: "mov r13, qword ptr [r13 + 0x170]",
        0x45119b5: "call 0x41ae280",
    },
    0x4513370: {
        0x4513377: "cmp dword ptr [rdi], 0",
        0x4513381: "@648e7b0",
        0x451337a: "je 0x45133a9",
        0x45133a0: "@648e5d8",
        0x45133bb: "@648e5e8",
        0x45133d8: "call 0x41ae280",
    },
    0x3d25960: {
        0x3d2596f: "@6478ac0",
        0x3d2597b: "lea rcx, [rdi + 0x48]",
        0x3d25984: "@6478ae8",
        0x3d25990: "lea rcx, [rdi + 0x90]",
        0x3d2599c: "@6478b10",
        0x3d259a8: "lea rcx, [rdi + 0xd8]",
        0x3d259b4: "@6478b38",
        0x3d259c0: "add rdi, 0x120",
        0x3d259cc: "@6478b60",
        0x3d25a4e: "call 0x41ad070",
    },
    0x46a4670: {
        0x46a4681: "mov rbp, qword ptr [rdi + 0x30]",
        0x46a4740: "mov r13, qword ptr [rdi + 0x10]",
        0x46a4757: "mov rbp, qword ptr [rdi + 8]",
        0x46a4766: "@648f6f8",
        0x46a476d: "@6493430",
        0x46a4790: "add rbp, 0x40",
        0x46a47b7: "lea rax, [rbp + 0x28]",
        0x46a481c: "@648f680",
        0x46a485a: "call 0x41adc70",
    },
    0x46a39a0: {
        0x46a39b1: "mov r13, qword ptr [rdi + 0x30]",
        0x46a3a70: "mov rcx, qword ptr [rdi + 0x10]",
        0x46a3a87: "mov r13, qword ptr [rdi + 8]",
        0x46a3a96: "@648f6f8",
        0x46a3a9d: "@64932f0",
        0x46a3ac0: "add r13, 0x38",
        0x46a3ae7: "lea rax, [r13 + 0x20]",
        0x46a3b4c: "@648f680",
        0x46a3b8a: "call 0x41adc70",
    },
    0x46a3710: {
        0x46a3721: "mov r13, qword ptr [rdi + 0x30]",
        0x46a37e0: "mov rcx, qword ptr [rdi + 0x10]",
        0x46a37f7: "mov r13, qword ptr [rdi + 8]",
        0x46a3803: "add r13, 0x1c",
        0x46a380e: "@648f900",
        0x46a3815: "@648f6f8",
        0x46a383d: "add r13, 0x30",
        0x46a3857: "lea rax, [r13 - 0x14]",
        0x46a38bc: "@648f680",
        0x46a38fa: "call 0x41adc70",
    },
    0x46a2510: {
        0x46a2521: "mov rbp, qword ptr [rdi + 0x30]",
        0x46a25e0: "mov r13, qword ptr [rdi + 0x10]",
        0x46a25f7: "mov rbp, qword ptr [rdi + 8]",
        0x46a2606: "@648f900",
        0x46a260d: "@6493200",
        0x46a2630: "add rbp, 0x40",
        0x46a2657: "lea rax, [rbp + 0x28]",
        0x46a26bc: "@648f680",
        0x46a26fa: "call 0x41adc70",
    },
    0x46a27a0: {
        0x46a27b1: "mov r13, qword ptr [rdi + 0x30]",
        0x46a2870: "mov rcx, qword ptr [rdi + 0x10]",
        0x46a2887: "mov r13, qword ptr [rdi + 8]",
        0x46a288f: "add r13, 0x20",
        0x46a289a: "@648f6f8",
        0x46a28a1: "@6493228",
        0x46a28b0: "lea rax, [r13 - 0x18]",
        0x46a28d1: "add r13, 0x38",
        0x46a294c: "@648f680",
        0x46a298a: "call 0x41adc70",
    },
    0x3d22310: {
        0x3d2231c: "@64787f8",
        0x3d22328: "add rdi, 0xc",
        0x3d22331: "@6477bd8",
        0x3d2236b: "call 0x41ae280",
    },
    0x3d24c20: {
        0x3d24c2c: "@6474268",
        0x3d24c38: "lea rcx, [rdi + 0x18]",
        0x3d24c41: "@64787f8",
        0x3d24c4d: "add rdi, 0x24",
        0x3d24c56: "@6477bd8",
        0x3d24ca3: "call 0x41adc70",
    },
    0x3d68850: {
        0x3d68861: "mov rbx, qword ptr [rdi + 0x10]",
        0x3d688a2: "mov r13, qword ptr [r14 + 8]",
        0x3d688ab: "imul rbp, rbx, 0x38",
        0x3d688be: "@647a1c8",
        0x3d688e6: "add r13, 0x38",
        0x3d68948: "@6479f20",
        0x3d68979: "call 0x41ae280",
    },
    0x41d6740: {
        0x41d674c: "@64829e0",
        0x41d6758: "add rdi, 0x14",
        0x41d6761: "@6482708",
        0x41d679b: "call 0x41ae280",
    },
    0x43043d0: {
        0x43043d0: "jmp 0x450e950",
    },
    0x450e950: {
        0x450e961: "mov r12, qword ptr [rdi + 0x18]",
        0x450e9e0: "mov rcx, qword ptr [rdi]",
        0x450e9e3: "mov rax, qword ptr [rdi + 0x10]",
        0x450e9ec: "cmovae rdx, rcx",
        0x450ea0d: "mov r14, qword ptr [rdi + 8]",
        0x450ea11: "lea rbx, [r14 + rax*8]",
        0x450ea3a: "add r13, 8",
        0x450ea3e: "@648e2b8",
        0x450eaab: "@648e1f0",
        0x450eade: "call 0x41ae280",
    },
    0x41f8050: {
        0x41f8050: "@64df600",
    },
    0x150d9e0: {
        0x150d9e0: "@64df600",
    },
    0x44e99f0: {
        0x44e99f0: "@64df530",
    },
    0x3d5e950: {
        0x3d5e950: "@64df5a0",
    },
    0x141b610: {
        0x141b61c: "mov rsi, qword ptr [rdi + 8]",
        0x141b620: "mov rdx, qword ptr [rdi + 0x10]",
        0x141b627: "call 0x141a8c0",
    },
}
for va, sites in bodies.items():
    end, digest, body = image.decode(va)
    by_va = {i.address:i for i in body}
    for site, expected in sites.items():
        i = by_va[site]
        actual = text(i)
        if expected.startswith("@"):
            assert "[rip " in actual, actual
            assert i.address + i.size + i.disp == int(expected[1:],16), hex(site)
        else:
            assert actual == expected, (hex(site),actual,expected)
    print(f"FDE {va:#x}..{end:#x} {digest} {len(sites)} checks")
for ptr,value in [(0x648e5d8,1),(0x648e5e8,0)]:
    assert rel[ptr+8] == 0x648e1f0
    assert int.from_bytes(read_va(image.data,rel[ptr],8),"little") == value
print("option words 1 and 0")
