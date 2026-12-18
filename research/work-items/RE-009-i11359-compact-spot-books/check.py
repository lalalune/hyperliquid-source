#!/usr/bin/env python3
"""Static checks of the #115 slot 2 visitor and its nested descriptors."""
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
row = bind(image.data)["slots"][2]
assert int(row["box_field"], 16) == 0x3ad8
assert int(row["method_0"], 16) == 0x5967d80
print("slot 2 at +0x3ad8, visitor 0x5967d80")
rel = relative_relocations(image.data)
for desc, size, method in [
    (0x64bb350, 288, 0x5968690),
    (0x64b6d30, 64, 0x5106a30),
    (0x64b6d58, 56, 0x4e35700),
    (0x64b6d80, 72, 0x43ca170),
    (0x64b6da8, 40, 0x59da350),
    (0x64b6dd0, 8, 0x457d480),
    (0x64b6df8, 32, 0x4da0ca0),
    (0x64b6e20, 8, 0x5829540),
    (0x64b6e48, 8, 0x58295f0),
    (0x649c7e0, 8, 0x44e8720),
    (0x649c808, 128, 0x52063b0),
    (0x649a6f0, 8, 0x14199b0),
    (0x64a3ba8, 16, 0x4d3ed00),
    (0x64a3bd0, 32, 0x4da1420),
    (0x64a3bf8, 32, 0x57ba140),
    (0x64a3c20, 16, 0x5209840),
    (0x649ca60, 16, 0x44e9840),
    (0x649a768, 8, 0x457d480),
    (0x648d010, 4, 0x4305830),
    (0x648d038, 8, 0x3916030),
    (0x64b0338, 32, 0x44eb2f0),
    (0x648c850, 12, 0x3d5e950),
    (0x648d290, 16, 0x44e9840),
    (0x649d978, 8, 0x3916030),
    (0x649d9a0, 8, 0x457d480),
    (0x649cfa0, 8, 0x14199b0),
    (0x648f6f8, 20, 0x41f8050),
    (0x64930e8, 128, 0x43cb030),
    (0x648f680, 8, 0x14199b0),
    (0x6487d30, 56, 0x46a3c30),
    (0x6487d58, 72, 0x46a5db0),
    (0x6493318, 8, 0x3916030),
    (0x6493340, 16, 0x4302e50),
    (0x64b6cf0, 24, 0x5aba080),
    (0x64b11c8, 8, 0x14199b0),
    (0x64bb2d8, 272, 0x59689e0),
    (0x649a790, 20, 0x41f8050),
    (0x649c9e8, 88, 0x59d5e10),
    (0x64b6ea0, 24, 0x5330270),
    (0x64b6ec8, 32, 0x57b9970),
    (0x64b6ef0, 32, 0x4da1060),
    (0x64a4760, 8, 0x457d480),
    (0x64b02c0, 8, 0x3916030),
    (0x649ca10, 8, 0x3916030),
    (0x649ca38, 216, 0x59d7fe0),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x64df5a8: 0x141b3c0,
    0x64e4d60: 0x457d480,
    0x64df538: 0x14199b0,
    0x64df4e8: 0x1419c90,
    0x64df530: 0x14199b0,
    0x64df5a0: 0x141b1e0,
    0x64df600: 0x141b9b0,
    0x64df5d8: 0x141ba80,
    0x64df5d0: 0x141b3c0,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x3916030: {
        0x3916030: "@64df530",
    },
    0x4305830: {
        0x4305830: "@64df4e8",
    },
    0x5209840: {
        0x5209860: "cmp qword ptr [rsi + 0x10], 2",
        0x5209892: "mov rdi, rbx",
        0x5209898: "call 0x58295f0",
        0x52098a1: "add rbx, 8",
        0x52098a5: "add r14, 0x18",
        0x52098ce: "mov rdi, rbx",
        0x52098d4: "@64df538",
    },
    0x5330270: {
        0x5330300: "mov rax, qword ptr [rdi]",
        0x5330323: "mov r15, qword ptr [rdi + 8]",
        0x5330369: "@64a4760",
        0x5330460: "mov rbp, qword ptr [r13]",
        0x5330470: "movzx r14d, word ptr [r13 + 0x60]",
        0x5330581: "cmp qword ptr [r13 + 0x10], 2",
        0x5330617: "@64df538",
        0x533028b: "mov r8, qword ptr [rdi + 0x10]",
        0x533034e: "lea rax, [r14*8 + 8]",
        0x533039b: "movzx ecx, word ptr [r13 + 0x62]",
        0x53303e0: "mov r13, qword ptr [r13 + 0x68]",
    },
    0x5829540: {
        0x5829560: "cmp qword ptr [rsi + 0x10], 2",
        0x5829599: "@64df5d0",
        0x58295a7: "add r14, 0x18",
        0x58295d3: "call 0x4ff2800",
    },
    0x5968690: {
        0x5968708: "lea rcx, [rdi + 0xe8]",
        0x5968714: "@64b6df8",
        0x5968720: "lea rcx, [rdi + 0x108]",
        0x5968738: "add rdi, 0x118",
        0x5968744: "@64b6e48",
        0x5968826: "call 0x4e1ba20",
        0x596869a: "lea rcx, [rdi + 0xa8]",
        0x59686a6: "@64b6d30",
        0x59686b2: "mov qword ptr [rsp + 0x18], rdi",
        0x59686b7: "@64b6d58",
        0x59686c3: "lea rcx, [rdi + 0x38]",
        0x59686cc: "@64b6d80",
        0x59686d8: "lea rcx, [rdi + 0x80]",
        0x59686e4: "@64b6da8",
        0x59686f0: "lea rcx, [rdi + 0x110]",
        0x59686fc: "@64b6dd0",
        0x596872c: "@64b6e20",
    },
    0x5967d80: {
        0x5967d80: "jmp 0x5aba6e0",
    },
    0x5aba6e0: {
        0x5aba6ee: "mov rbx, qword ptr [rdi + 0x10]",
        0x5aba72e: "mov r15, qword ptr [r14 + 8]",
        0x5aba751: "@64bb350",
        0x5aba776: "add r15, 0x120",
        0x5aba7eb: "cmp qword ptr [rsi + 0x10], 2",
        0x5aba7fa: "lea rax, [r14 + 0x18]",
        0x5aba845: "call qword ptr [rbx + 0x18]",
        0x5aba889: "@64df538",
    },
    0x5106a30: {
        0x5106a30: "jmp 0x5869e80",
    },
    0x5869e80: {
        0x5869e97: "mov qword ptr [rsp + 0x18], 2",
        0x5869eb0: "cmp qword ptr [rsi + 0x10], 2",
        0x5869f07: "mov qword ptr [rbx + 0x10], 1",
        0x5869f20: "cmp qword ptr [rbx + 0x10], 1",
        0x5869f2b: "mov r14, qword ptr [rbx + 8]",
        0x5869f5f: "call 0x4d9e340",
        0x5869fc3: "cmp qword ptr [rbx + 0x10], 1",
        0x5869fcc: "add r15, 0x20",
        0x5869fd0: "mov r14, qword ptr [rbx + 8]",
        0x5869ffb: "call 0x4d9e340",
        0x586a004: "add rbx, 0x18",
        0x586a02b: "lea rdi, [rsp + 0x18]",
        0x586a033: "@64df538",
    },
    0x4d9e340: {
        0x4d9e351: "mov rdx, qword ptr [rdi + 0x18]",
        0x4d9e404: "mov rcx, qword ptr [rdi + 0x10]",
        0x4d9e40d: "cmovae rax, rbx",
        0x4d9e489: "mov rax, qword ptr [rdi + 8]",
        0x4d9e4f7: "@649c7e0",
        0x4d9e4fe: "@649c808",
        0x4d9e532: "cmp rdi, 2",
        0x4d9e569: "lea rax, [r13 + 0x88]",
        0x4d9e575: "lea rbp, [r13 + 8]",
        0x4d9e614: "@649a6f0",
        0x4d9e650: "call 0x4e1bea0",
    },
    0x44e8720: {
        0x44e8720: "@64df5a8",
    },
    0x52063b0: {
        0x5206403: "lea rdx, [rdi + 0x20]",
        0x5206411: "add rdi, 0x70",
        0x52063ba: "mov qword ptr [rsp + 8], rdi",
        0x52063bf: "@64a3ba8",
        0x52063cb: "lea rdx, [rdi + 0x10]",
        0x52063d4: "mov qword ptr [rsp + 0x20], rcx",
        0x52063d9: "lea rdx, [rdi + 0x50]",
        0x52063e2: "@64a3bd0",
        0x52063ee: "lea rdx, [rdi + 0x30]",
        0x52063f7: "@64a3bf8",
        0x520640c: "mov qword ptr [rsp + 0x50], rcx",
        0x520641a: "@64a3c20",
        0x52064bb: "call 0x4e1ab10",
    },
    0x4d3ed00: {
        0x4d3ed13: "cmp dword ptr [rdi], 1",
        0x4d3ed16: "jne 0x4d3edb3",
        0x4d3ed2d: "cmp qword ptr [rsi + 0x10], 2",
        0x4d3ed38: "add rdi, 8",
        0x4d3ed70: "@64e4d60",
        0x4d3ed7e: "add rbx, 0x18",
        0x4d3edaa: "@459280",
        0x4d3edc0: "cmp qword ptr [rsi + 0x10], 2",
        0x4d3edf8: "@459348",
        0x4d3ee02: "@64df538",
    },
    0x4da1420: {
        0x4da1431: "mov rdx, qword ptr [rdi + 0x18]",
        0x4da14e4: "mov rcx, qword ptr [rdi + 0x10]",
        0x4da14ed: "cmovae rax, rbx",
        0x4da1569: "mov rax, qword ptr [rdi + 8]",
        0x4da15c5: "@649ca60",
        0x4da15cc: "@649a768",
        0x4da1602: "cmp rsi, 2",
        0x4da1639: "lea rax, [r13 + 0x18]",
        0x4da1642: "lea rbp, [r13 + 0x10]",
        0x4da16e4: "@649a6f0",
        0x4da1720: "call 0x4e1bea0",
    },
    0x44e9840: {
        0x44e9847: "lea rcx, [rdi + 8]",
        0x44e9850: "@648d010",
        0x44e9861: "@648d038",
        0x44e989b: "call 0x41ae280",
    },
    0x57ba140: {
        0x57ba15b: "mov r12, qword ptr [rdi + 0x18]",
        0x57ba1d3: "mov r13, qword ptr [rdi]",
        0x57ba1d6: "mov rbx, qword ptr [rdi + 0x10]",
        0x57ba1df: "cmovae rax, r13",
        0x57ba201: "mov r14, qword ptr [rdi + 8]",
        0x57ba239: "add r12, 0x20",
        0x57ba23d: "@64b0338",
        0x57ba2c4: "cmp qword ptr [rdx + 0x10], 2",
        0x57ba31d: "call qword ptr [rbx + 0x18]",
        0x57ba36a: "@64df538",
    },
    0x44eb2f0: {
        0x44eb2f7: "lea rcx, [rdi + 0x10]",
        0x44eb300: "@648c850",
        0x44eb311: "@648d290",
        0x44eb34b: "call 0x41ae280",
    },
    0x4e35700: {
        0x4e35711: "mov r13, qword ptr [rdi + 0x30]",
        0x4e357d0: "mov rcx, qword ptr [rdi + 0x10]",
        0x4e357e7: "mov r13, qword ptr [rdi + 8]",
        0x4e357f3: "add r13, 0x10",
        0x4e357fe: "@649d978",
        0x4e35805: "@649d9a0",
        0x4e3582d: "add r13, 0x18",
        0x4e35847: "lea rax, [r13 - 8]",
        0x4e358ac: "@649cfa0",
        0x4e358ea: "call 0x4e1bea0",
    },
    0x43ca170: {
        0x43ca182: "cmp qword ptr [rsi + 0x10], 1",
        0x43ca1ab: "call 0x46a0fb0",
        0x43ca1ce: "call 0x46a1590",
    },
    0x46a1590: {
        0x46a15a1: "mov r13, qword ptr [rdi + 0x30]",
        0x46a1660: "mov rcx, qword ptr [rdi + 0x10]",
        0x46a1677: "mov r13, qword ptr [rdi + 8]",
        0x46a168a: "@648f6f8",
        0x46a1691: "@64930e8",
        0x46a16b0: "add r13, 0xa0",
        0x46a16dd: "lea rax, [r13 + 0x88]",
        0x46a1745: "@648f680",
        0x46a1783: "call 0x41adc70",
    },
    0x43cb030: {
        0x43cb03c: "@6487d30",
        0x43cb048: "add rdi, 0x38",
        0x43cb051: "@6487d58",
        0x43cb08b: "call 0x41ae280",
    },
    0x46a3c30: {
        0x46a3c41: "mov rbp, qword ptr [rdi + 0x30]",
        0x46a3d00: "mov r13, qword ptr [rdi + 0x10]",
        0x46a3d17: "mov rbp, qword ptr [rdi + 8]",
        0x46a3d1b: "shl r13, 5",
        0x46a3d26: "@6493318",
        0x46a3d2d: "@6493340",
        0x46a3d4c: "mov qword ptr [rax + rcx], rbp",
        0x46a3d50: "add rbp, 0x20",
        0x46a3d77: "lea rax, [rbp + 0x18]",
        0x46a3ddc: "@648f680",
        0x46a3e1a: "call 0x41adc70",
    },
    0x46a5db0: {
        0x46a5dc1: "mov rbp, qword ptr [rdi + 0x30]",
        0x46a5e7f: "mov r13, qword ptr [rdi + 0x10]",
        0x46a5e96: "mov rbp, qword ptr [rdi + 8]",
        0x46a5e9a: "shl r13, 5",
        0x46a5ea8: "@6493340",
        0x46a5eaf: "@6493318",
        0x46a5ecc: "lea rdx, [rbp + 0x18]",
        0x46a5ee1: "add rbp, 0x20",
        0x46a5f06: "mov qword ptr [rax + rcx], rbp",
        0x46a5f5b: "@648f680",
        0x46a5f99: "call 0x41adc70",
    },
    0x4302e50: {
        0x4302e50: "@64df5d8",
    },
    0x141ba80: {
        0x141ba85: "movups xmm0, xmmword ptr [rdi]",
        0x141bab3: "add rcx, 0x10",
    },
    0x59da350: {
        0x59da35c: "@64b6cf0",
        0x59da368: "lea rcx, [rdi + 0x18]",
        0x59da371: "@64b11c8",
        0x59da37d: "add rdi, 0x20",
        0x59da3cc: "call 0x4e1bea0",
    },
    0x5aba080: {
        0x5aba08e: "mov rbx, qword ptr [rdi + 0x10]",
        0x5aba0ce: "mov r15, qword ptr [r14 + 8]",
        0x5aba0d7: "imul rbp, rbx, 0x110",
        0x5aba0ed: "@64bb2d8",
        0x5aba116: "add r15, 0x110",
        0x5aba18b: "cmp qword ptr [rsi + 0x10], 2",
        0x5aba1e5: "call qword ptr [rbx + 0x18]",
        0x5aba229: "@64df538",
    },
    0x457d480: {
        0x457d480: "@64df538",
    },
    0x4da0ca0: {
        0x4da0cb1: "mov rdx, qword ptr [rdi + 0x18]",
        0x4da0d64: "mov rcx, qword ptr [rdi + 0x10]",
        0x4da0d6d: "cmovae rax, rbx",
        0x4da0de9: "mov rax, qword ptr [rdi + 8]",
        0x4da0e42: "@649a790",
        0x4da0e49: "@649c9e8",
        0x4da0eb9: "lea rax, [r13 + 0x70]",
        0x4da0ec2: "lea rbp, [r13 + 0x18]",
        0x4da0f64: "@649a6f0",
        0x4da0fa0: "call 0x4e1bea0",
    },
    0x59d5e10: {
        0x59d5e17: "lea rcx, [rdi + 0x40]",
        0x59d5e20: "@64b6ea0",
        0x59d5e2c: "mov qword ptr [rsp + 0x18], rdi",
        0x59d5e31: "@64b6ec8",
        0x59d5e3d: "add rdi, 0x20",
        0x59d5e46: "@64b6ef0",
        0x59d5e93: "call 0x4e1bea0",
    },
    0x57b9970: {
        0x57b998b: "mov r12, qword ptr [rdi + 0x18]",
        0x57b9a03: "mov rcx, qword ptr [rdi]",
        0x57b9a06: "mov rax, qword ptr [rdi + 0x10]",
        0x57b9a0f: "cmovae rdx, rcx",
        0x57b9a30: "mov r14, qword ptr [rdi + 8]",
        0x57b9a59: "add r12, 8",
        0x57b9a5d: "@64b02c0",
        0x57b9ae4: "cmp qword ptr [rdx + 0x10], 2",
        0x57b9b3d: "call qword ptr [rbx + 0x18]",
        0x57b9b8a: "@64df538",
    },
    0x4da1060: {
        0x4da1071: "mov rdx, qword ptr [rdi + 0x18]",
        0x4da1124: "mov rcx, qword ptr [rdi + 0x10]",
        0x4da112d: "cmovae rax, rbx",
        0x4da11a9: "mov rax, qword ptr [rdi + 8]",
        0x4da11ad: "imul rdi, rcx, 0xe0",
        0x4da120b: "@649ca10",
        0x4da1212: "@649ca38",
        0x4da1242: "cmp rsi, 2",
        0x4da1279: "lea rax, [r13 + 0xe0]",
        0x4da1285: "lea rbp, [r13 + 8]",
        0x4da1324: "@649a6f0",
        0x4da1360: "call 0x4e1bea0",
    },
    0x58295f0: {
        0x5829610: "cmp qword ptr [rsi + 0x10], 2",
        0x5829649: "@64df530",
        0x5829657: "add r14, 0x18",
        0x5829683: "call 0x4ff2800",
    },
    0x4ff2800: {
        0x4ff2800: "xor eax, eax",
        0x4ff2805: "seto al",
        0x4ff280b: "ret",
    },
    0x1419c90: {
        0x1419c95: "mov ecx, dword ptr [rdi]",
        0x1419cbd: "add rax, 4",
    },
    0x3d5e950: {
        0x3d5e950: "@64df5a0",
    },
    0x41f8050: {
        0x41f8050: "@64df600",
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

for va, marker in ((0x459280,1),(0x459348,0)):
    assert int.from_bytes(read_va(image.data,va,8),"little") == marker
    print(f"option word {marker} at {va:#x}")
