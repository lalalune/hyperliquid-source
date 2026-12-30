#!/usr/bin/env python3
"""Static checks of the #115 slot 41 visitor and its nested descriptors."""
from pathlib import Path
import json
import sys

if not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[3]
TRAVERSAL = ROOT / "research/work-items/RE-009-node115-tracker-map-traversal"
sys.path[:0] = [str(TRAVERSAL), str(ROOT / "tools")]
from verify import Image, analyse, OTHER_RUNNER, text
from freeze_snapshot_115 import read_va, relative_relocations
from abci_hash_slots_115 import bind

image = Image()
image.md.detail = True
row = bind(image.data)["slots"][41]
assert int(row["box_field"], 16) == 0x40c0
assert int(row["method_0"], 16) == 0x3d26420
print("slot 41 at +0x40c0, visitor 0x3d26420")
templates = json.loads((TRAVERSAL / "records.json").read_text(encoding="utf-8"))["templates"]
for va, stride, offset in [
    (0x3c5be70, 40, 16),
]:
    bound, dispatch, loop = analyse(image, va, OTHER_RUNNER)
    assert {"dispatch":dispatch, "loop":loop} == templates
    assert (int(bound["stride"],16), int(bound["value_offset"],16)) == (stride, offset)
    print(f"{va:#x} verified map spans, stride {stride}, value offset {offset}")

rel = relative_relocations(image.data)
for desc, size, method in [
    (0x6478d18, 32, 0x3c5be70),
    (0x6478908, 32, 0x3c57ad0),
    (0x6478d40, 32, 0x3c68540),
    (0x6473ff8, 8, 0x14199b0),
    (0x64742b8, 8, 0x1419900),
    (0x6474358, 12, 0x3d5e950),
    (0x6477688, 24, 0x3d67830),
    (0x6476bc0, 20, 0x41f8050),
    (0x647a038, 328, 0x3d265a0),
    (0x6479f20, 8, 0x14199b0),
    (0x6478d68, 240, 0x3714e60),
    (0x6478d90, 16, 0x3d27930),
    (0x6474380, 1, 0x1419d40),
    (0x6478db8, 16, 0x4514970),
    (0x6478de0, 33, 0x3d2e2d0),
    (0x6477048, 8, 0x14199b0),
    (0x648ed78, 8, 0x3916030),
    (0x64796c8, 20, 0x41f8050),
    (0x64796a0, 32, 0x3916970),
    (0x64652c8, 8, 0x14199b0),
    (0x6469418, 16, 0x43d0c10),
    (0x64695a8, 1, 0x44ec890),
    (0x64696c0, 16, 0x4719390),
    (0x6469710, 16, 0x3bca8c0),
    (0x6469760, 12, 0x3bc9a90),
    (0x6469a80, 16, 0x442e230),
    (0x6469b70, 1, 0x459c120),
    (0x6469e68, 16, 0x46712a0),
    (0x6469f80, 8, 0x4718810),
    (0x648ee40, 8, 0x459ca90),
    (0x64884f8, 1, 0x1419d40),
    (0x6488138, 8, 0x14199b0),
    (0x648f978, 4, 0x46f53e0),
    (0x648f748, 8, 0x459ca90),
    (0x64758f8, 4, 0x46f53e0),
    (0x6475b88, 8, 0x459ca40),
    (0x6475920, 4, 0x43084e0),
    (0x6488340, 8, 0x459ca90),
    (0x648ebe8, 1, 0x1419d40),
    (0x648f720, 8, 0x459c960),
    (0x64914a0, 1, 0x472e2d0),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x64df530: 0x14199b0,
    0x64df538: 0x14199b0,
    0x64df4d8: 0x14199b0,
    0x64df600: 0x141b9b0,
    0x64df5a0: 0x141b1e0,
    0x64df5b8: 0x141b530,
    0x64df4e8: 0x1419c90,
    0x64df5b0: 0x141b470,
    0x6478d88: 0x3714df0,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x1419900: {
        0x1419905: "movsd xmm0, qword ptr [rdi]",
        0x1419933: "add rax, 8",
        0x141992e: "movsd qword ptr [rcx + rax], xmm0",
    },
    0x3916030: {
        0x3916030: "@64df530",
    },
    0x3916970: {
        0x3916970: "@64df5b8",
    },
    0x4514970: {
        0x4514977: "cmp dword ptr [rdi], 1",
        0x4514985: "@648ed78",
        0x451497c: "add rdi, 8",
        0x45149a4: "@648e5d8",
        0x45149bf: "@648e5e8",
        0x45149dc: "call 0x41ae280",
    },
    0x4718810: {
        0x4718822: "cmp qword ptr [rsi + 0x10], 1",
        0x4718833: "mov rbx, qword ptr [rsi + 8]",
        0x4718876: "@64df530",
    },
    0x4719390: {
        0x4719397: "lea rcx, [rdi + 8]",
        0x47193a0: "@648f978",
        0x47193ac: "mov qword ptr [rsp + 0x18], rdi",
        0x47193b1: "@648f748",
        0x47193eb: "call 0x41ae280",
    },
    0x3d26420: {
        0x3d2642f: "@6478d18",
        0x3d2643b: "lea rcx, [rdi + 0x20]",
        0x3d26444: "@6478908",
        0x3d26450: "lea rcx, [rdi + 0x40]",
        0x3d26459: "@6478d40",
        0x3d26465: "lea rcx, [rdi + 0x60]",
        0x3d2646e: "@6473ff8",
        0x3d2647a: "lea rdx, [rdi + 0x68]",
        0x3d26483: "mov qword ptr [rsp + 0x50], rcx",
        0x3d26488: "add rdi, 0x70",
        0x3d26491: "@64742b8",
        0x3d26532: "call 0x41ade90",
    },
    0x3c5be70: {
        0x3c5c015: "@6474358",
        0x3c5c01c: "@6477688",
        0x3c5c134: "@6473ff8",
        0x3c5c170: "call 0x41adc70",
    },
    0x3c57ad0: {
        0x3c57ae1: "mov rdx, qword ptr [rdi + 0x18]",
        0x3c57b84: "cmp r15, rbx",
        0x3c57b8d: "je 0x3c57bfc",
        0x3c57b98: "mov rax, qword ptr [rdi + 0x10]",
        0x3c57ba1: "cmovae rcx, r15",
        0x3c57ba5: "sub rax, rcx",
        0x3c57bab: "sub rdx, rax",
        0x3c57bb1: "sub rcx, rdx",
        0x3c57bb4: "ja 0x3c57c21",
        0x3c57c21: "mov rdx, qword ptr [rdi + 8]",
        0x3c57c25: "shl rax, 5",
        0x3c57c2c: "shl r15, 5",
        0x3c57c33: "shl rcx, 5",
        0x3c57c3a: "mov esi, 2",
        0x3c57c7a: "@6476bc0",
        0x3c57c81: "@6473ff8",
        0x3c57cb2: "cmp rsi, 2",
        0x3c57ccc: "movups xmm0, xmmword ptr [rcx + 0x10]",
        0x3c57cd0: "movups xmmword ptr [rcx], xmm0",
        0x3c57ce9: "lea rax, [r13 + 0x20]",
        0x3c57cf2: "lea rbp, [r13 + 0x18]",
        0x3c57dcb: "call 0x41adc70",
        0x3c57b22: "mov r15, qword ptr [rdi]",
    },
    0x3c68540: {
        0x3c686ea: "@6476bc0",
        0x3c686f1: "@6474358",
        0x3c68804: "@6473ff8",
        0x3c68840: "call 0x41adc70",
        0x3c68551: "mov rdx, qword ptr [rdi + 0x18]",
        0x3c68592: "mov r15, qword ptr [rdi]",
        0x3c685f4: "cmp r15, rbx",
        0x3c685fd: "je 0x3c6866c",
        0x3c68608: "mov rax, qword ptr [rdi + 0x10]",
        0x3c68611: "cmovae rcx, r15",
        0x3c68615: "sub rax, rcx",
        0x3c6861b: "sub rdx, rax",
        0x3c68621: "sub rcx, rdx",
        0x3c68624: "ja 0x3c68691",
        0x3c68691: "mov rdx, qword ptr [rdi + 8]",
        0x3c68695: "shl rax, 5",
        0x3c6869c: "shl r15, 5",
        0x3c686a3: "shl rcx, 5",
        0x3c686aa: "mov esi, 2",
        0x3c68722: "cmp rsi, 2",
        0x3c6873c: "movups xmm0, xmmword ptr [rcx + 0x10]",
        0x3c68740: "movups xmmword ptr [rcx], xmm0",
        0x3c68759: "lea rax, [r13 + 0x20]",
        0x3c68762: "lea rbp, [r13 + 0x14]",
    },
    0x3d67830: {
        0x3d67841: "mov rbx, qword ptr [rdi + 0x10]",
        0x3d67882: "mov r13, qword ptr [r14 + 8]",
        0x3d6788b: "imul rbp, rbx, 0x148",
        0x3d678a1: "@647a038",
        0x3d678c6: "add r13, 0x148",
        0x3d6792e: "@6479f20",
        0x3d6795f: "call 0x41ae280",
    },
    0x3d265a0: {
        0x3d265aa: "lea rcx, [rdi + 0x110]",
        0x3d265b6: "@6476bc0",
        0x3d265c2: "lea rcx, [rdi + 0x10]",
        0x3d265cb: "@6478d68",
        0x3d265d7: "lea rcx, [rdi + 0x100]",
        0x3d265e3: "@6478d90",
        0x3d265ef: "lea rcx, [rdi + 0x124]",
        0x3d265fb: "@6474380",
        0x3d26607: "mov qword ptr [rsp + 0x48], rdi",
        0x3d2660c: "@6478db8",
        0x3d26618: "add rdi, 0x125",
        0x3d26624: "@6478de0",
        0x3d266c5: "call 0x41ade90",
    },
    0x3d27930: {
        0x3d2793c: "@6477048",
        0x3d27948: "add rdi, 8",
        0x3d27951: "@6473ff8",
        0x3d2798b: "call 0x41ae280",
    },
    0x3d2e2d0: {
        0x3d2e2d7: "lea rcx, [rdi + 1]",
        0x3d2e2db: "cmp byte ptr [rdi], 1",
        0x3d2e2de: "jne 0x3d2e2ff",
        0x3d2e2e8: "mov qword ptr [rsp + 8], 1",
        0x3d2e2f6: "@64796c8",
        0x3d2e307: "mov qword ptr [rsp + 8], 0",
        0x3d2e315: "@64796a0",
        0x3d2e321: "mov qword ptr [rsp + 0x20], 2",
        0x3d2e332: "@6473ff8",
        0x3d2e346: "call 0x41aed60",
    },
    0x141b530: {
        0x141b535: "movups xmm0, xmmword ptr [rdi]",
        0x141b538: "movups xmm1, xmmword ptr [rdi + 0x10]",
        0x141b575: "add rcx, 0x20",
    },
    0x3714df0: {
        0x3714e2b: "mov qword ptr [rbx], 0x5d",
        0x3714e36: "mov qword ptr [rbx + 0x10], 0x5d",
    },
    0x3714e60: {
        0x3714e64: "mov rax, qword ptr [rdi]",
        0x3714e67: "sub rax, 0x86",
        0x3714e6d: "mov ecx, 0x14",
        0x3714e72: "cmovae rcx, rax",
        0x3714e76: "@79c1bc",
        0x3714e7d: "movsxd rcx, dword ptr [rax + rcx*4]",
        0x3714e81: "add rcx, rax",
        0x3714e84: "jmp rcx",
        0x3715c11: "mov qword ptr [rsp + 0x20], 0x5c",
        0x3715c22: "@64652c8",
        0x3715c39: "call 0x41aed60",
    },
    0x41aed60: {
        0x41aed96: "mov rcx, qword ptr [rsi]",
        0x41aed99: "mov rbp, qword ptr [rdi + 0x10]",
        0x41aedac: "mov rax, qword ptr [rsi + 0x18]",
        0x41aedcb: "lea rax, [rcx + rcx*2]",
        0x41aedcf: "lea r14, [rbx + rax*8]",
        0x41aee06: "call qword ptr [r12 + 0x18]",
        0x41aee6e: "call qword ptr [rax + 0x18]",
    },
    0x43d0c10: {
        0x43d0c22: "cmp qword ptr [rsi + 0x10], 1",
        0x43d0c6e: "call 0x4514c70",
    },
    0x4514c70: {
        0x4514c77: "cmp dword ptr [rdi], 1",
        0x4514c7a: "jne 0x4514cad",
        0x4514c7c: "add rdi, 8",
        0x4514c85: "@648ee40",
        0x4514ca4: "@648e5d8",
        0x4514cbf: "@648e5e8",
        0x4514cdc: "call 0x41ae280",
    },
    0x44ec890: {
        0x44ec897: "mov qword ptr [rsp], 0",
        0x44ec89f: "mov qword ptr [rsp + 8], 0",
        0x44ec8ad: "@64884f8",
        0x44ec8b9: "mov qword ptr [rsp + 0x20], 1",
        0x44ec8ca: "@6488138",
        0x44ec8de: "call 0x41aed60",
    },
    0x3bca8c0: {
        0x3bca8c7: "lea rcx, [rdi + 8]",
        0x3bca8d0: "@64758f8",
        0x3bca8dc: "lea rcx, [rdi + 0xc]",
        0x3bca8e5: "@6474380",
        0x3bca8f1: "mov qword ptr [rsp + 0x28], rdi",
        0x3bca8f6: "@6475b88",
        0x3bca943: "call 0x41adc70",
    },
    0x3bc9a90: {
        0x3bc9a97: "lea rcx, [rdi + 4]",
        0x3bc9aa0: "@64758f8",
        0x3bc9aac: "lea rcx, [rdi + 8]",
        0x3bc9ab5: "@6474380",
        0x3bc9ac1: "mov qword ptr [rsp + 0x28], rdi",
        0x3bc9ac6: "@6475920",
        0x3bc9b13: "call 0x41adc70",
    },
    0x442e230: {
        0x442e23c: "@6488340",
        0x442e248: "add rdi, 8",
        0x442e251: "@64884f8",
        0x442e28b: "call 0x41ae280",
    },
    0x459c120: {
        0x459c132: "cmp qword ptr [rsi + 0x10], 1",
        0x459c17e: "call 0x45142f0",
    },
    0x45142f0: {
        0x4514358: "call 0x41ae280",
        0x45142f7: "cmp byte ptr [rdi], 2",
        0x45142fa: "jne 0x4514317",
        0x451430e: "@648e5e8",
        0x451431c: "@648ebe8",
        0x451433b: "@648e5d8",
    },
    0x46712a0: {
        0x46712ac: "@648f720",
        0x46712b8: "add rdi, 8",
        0x46712c1: "@64914a0",
        0x46712fb: "call 0x41ae280",
    },
    0x46f53e0: {
        0x46f53e0: "@64df4e8",
    },
    0x459ca90: {
        0x459ca90: "@64df530",
    },
    0x459ca40: {
        0x459ca40: "@64df4d8",
    },
    0x43084e0: {
        0x43084e0: "@64df5b0",
    },
    0x459c960: {
        0x459c960: "@64df538",
    },
    0x1419c90: {
        0x1419c95: "mov ecx, dword ptr [rdi]",
        0x1419cbd: "add rax, 4",
    },
    0x141b470: {
        0x141b475: "mov ecx, dword ptr [rdi]",
        0x141b49d: "add rax, 4",
    },
    0x1419d40: {
        0x1419d45: "movzx ecx, byte ptr [rdi]",
        0x1419d6b: "mov byte ptr [rdx + rax], cl",
        0x1419d6e: "inc rax",
    },
    0x3d5e950: {
        0x3d5e950: "@64df5a0",
    },
    0x41f8050: {
        0x41f8050: "@64df600",
    },
    0x472e2d0: {
        0x472e2df: "cmp byte ptr [rdi], 1",
        0x472e2e2: "jne 0x472e322",
        0x472e2e4: "mov qword ptr [rsp], 1",
        0x472e322: "mov qword ptr [rsp], 0",
        0x472e36b: "mov rdi, rsp",
        0x472e371: "@64df538",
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
# Recover each selected branch directly from the signed jump table.
# The lowered fallback index 20 is outside this selected set.
_, _, body = image.decode(0x3714e60)
sites = {i.address: n for n, i in enumerate(body)}
for variant, descriptor in {
    18:0x6469418, 28:0x64695a8, 35:0x64696c0,
    37:0x6469710, 39:0x6469760, 59:0x6469a80,
    65:0x6469b70, 84:0x6469e68, 91:0x6469f80,
}.items():
    table = 0x79c1bc
    disp = read_va(image.data, table + 4 * variant, 4)
    address = table + int.from_bytes(disp, "little", signed=True)
    start = sites[address]
    arm = body[start:start+6]
    assert [text(i) for i in arm[:4]] == [
        "add rdi, 8",
        f"mov qword ptr [rsp], {variant:#x}",
        f"mov qword ptr [rsp + 8], {variant:#x}",
        "mov qword ptr [rsp + 0x10], rdi",
    ], hex(address)
    assert arm[4].mnemonic == "lea"
    assert arm[4].address + arm[4].size + arm[4].disp == descriptor
    assert text(arm[5]) == "jmp 0x3715c0c"
    print(f"action {variant} storage {variant+134:#x} -> {address:#x}, descriptor {descriptor:#x}")
