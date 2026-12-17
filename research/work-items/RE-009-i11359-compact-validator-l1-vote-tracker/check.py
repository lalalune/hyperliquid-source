#!/usr/bin/env python3
"""Static checks of the #115 slot 39 visitor and its nested descriptors."""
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
row = bind(image.data)["slots"][39]
assert int(row["box_field"], 16) == 0x4058
assert int(row["method_0"], 16) == 0x35c41c0
print("slot 39 at +0x4058, visitor 0x35c41c0")
rel = relative_relocations(image.data)
for desc, size, method in [
    (0x6465430, 16, 0x46f4560),
    (0x6465458, 32, 0x3c54dc0),
    (0x6465390, 1, 0x1419d40),
    (0x6465480, 16, 0x41d62d0),
    (0x6482800, 8, 0x1419900),
    (0x6482828, 0, 0x41d6980),
    (0x64771d8, 176, 0x459d000),
    (0x6477200, 128, 0x37bd880),
    (0x6473ff8, 8, 0x14199b0),
    (0x648f888, 24, 0x459c980),
    (0x648f8b0, 24, 0x459c980),
    (0x648f6f8, 20, 0x41f8050),
    (0x648f658, 24, 0x4507070),
    (0x648f608, 1, 0x1419d40),
    (0x648f680, 8, 0x14199b0),
    (0x648f8d8, 176, 0x43d10f0),
    (0x648f720, 8, 0x459c960),
    (0x648f900, 20, 0x150d9e0),
    (0x64679b0, 12, 0x3d5e950),
    (0x646a808, 72, 0x3ef3a20),
    (0x646a830, 40, 0x430a090),
    (0x6467e30, 24, 0x141b610),
    (0x6467ef8, 32, 0x3c5dc70),
    (0x6484e48, 32, 0x41d5950),
    (0x6476f08, 20, 0x41f8050),
    (0x6476f58, 8, 0x43c6a50),
    (0x6487b08, 8, 0x14199b0),
    (0x6487b30, 0, 0x430b920),
    (0x6476cd8, 0, 0x3b84cf0),
    (0x64777f0, 40, 0x3657c20),
    (0x6467c48, 1, 0x35c2d50),
    (0x6467d88, 32, 0x3c54280),
    (0x64652a0, 0, 0x35c4530),
    (0x64652c8, 8, 0x14199b0),
    (0x6477138, 64, 0x364d0d0),
    (0x6467ae0, 32, 0x3c5f6b0),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x64df538: 0x14199b0,
    0x64df530: 0x14199b0,
    0x64df5d0: 0x141b3c0,
    0x64df600: 0x141b9b0,
    0x64df5a0: 0x141b1e0,
    0x6476cf8: 0x1419df0,
    0x64652c0: 0x1419df0,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x1419900: {
        0x1419905: "movsd xmm0, qword ptr [rdi]",
        0x1419933: "add rax, 8",
        0x141992e: "movsd qword ptr [rcx + rax], xmm0",
    },
    0x4507070: {
        0x4507080: "mov rdx, qword ptr [rdi + 0x10]",
        0x4507087: "call 0x141a8c0",
        0x450707c: "mov rsi, qword ptr [rdi + 8]",
    },
    0x35c41c0: {
        0x35c41ca: "lea rcx, [rdi + 0x20]",
        0x35c41d3: "@6465430",
        0x35c41df: "mov qword ptr [rsp + 0x18], rdi",
        0x35c41e4: "@6465458",
        0x35c41f0: "lea rcx, [rdi + 0x40]",
        0x35c41f9: "@6465390",
        0x35c4205: "add rdi, 0x30",
        0x35c420e: "@6465480",
        0x35c4271: "call 0x41ad9a0",
    },
    0x41d62d0: {
        0x41d62dc: "@6482800",
        0x41d62e8: "lea rdx, [rdi + 8]",
        0x41d62f1: "mov qword ptr [rsp + 0x20], rcx",
        0x41d62f6: "add rdi, 0x10",
        0x41d62ff: "@6482828",
        0x41d634c: "call 0x41adc70",
    },
    0x3c54dc0: {
        0x3c54dd1: "mov rdx, qword ptr [rdi + 0x18]",
        0x3c54e84: "mov rcx, qword ptr [rdi + 0x10]",
        0x3c54e8d: "cmovae rax, rbx",
        0x3c54f09: "mov rax, qword ptr [rdi + 8]",
        0x3c54f0d: "imul rdi, rcx, 0x130",
        0x3c54f17: "imul rcx, rbx, 0x130",
        0x3c54f21: "imul rdx, rdx, 0x130",
        0x3c54f2b: "mov esi, 2",
        0x3c54f6b: "@64771d8",
        0x3c54f72: "@6477200",
        0x3c54fa2: "cmp rsi, 2",
        0x3c54fbc: "movups xmm0, xmmword ptr [rcx + 0x10]",
        0x3c54fc0: "movups xmmword ptr [rcx], xmm0",
        0x3c54fdd: "lea rax, [r13 + 0x130]",
        0x3c54fe9: "lea rbp, [r13 + 0xb0]",
        0x3c55097: "@6473ff8",
        0x3c550d3: "call 0x41adc70",
    },
    0x459d000: {
        0x459d00a: "mov rcx, qword ptr [rdi]",
        0x459d00d: "movabs rdx, 0x7ffffffffffffff3",
        0x459d017: "lea rdi, [rcx + rdx]",
        0x459d01b: "add rdx, 0x19",
        0x459d01f: "cmp rcx, rdx",
        0x459d022: "mov ecx, 5",
        0x459d027: "cmova rcx, rdi",
        0x459d02e: "@7d3ec0",
        0x459d035: "movsxd rcx, dword ptr [rdx + rcx*4]",
        0x459d039: "add rcx, rdx",
        0x459d03c: "jmp rcx",
        0x459d03e: "add rax, 8",
        0x459d042: "mov qword ptr [rsp], 0",
        0x459d04a: "mov qword ptr [rsp + 8], 0",
        0x459d058: "@648f888",
        0x459d064: "lea rcx, [rax + 8]",
        0x459d068: "add rax, 0x20",
        0x459d06c: "mov qword ptr [rsp], 4",
        0x459d074: "mov qword ptr [rsp + 8], 7",
        0x459d082: "@648f888",
        0x459d08e: "mov qword ptr [rsp + 0x20], 8",
        0x459d097: "jmp 0x459d145",
        0x459d09c: "lea rcx, [rax + 8]",
        0x459d0a0: "add rax, 0x20",
        0x459d0a4: "mov qword ptr [rsp], 2",
        0x459d0ac: "mov qword ptr [rsp + 8], 3",
        0x459d0ba: "@648f8b0",
        0x459d0c6: "mov qword ptr [rsp + 0x20], 4",
        0x459d0d4: "@648f6f8",
        0x459d0dd: "lea rcx, [rax + 8]",
        0x459d0e1: "add rax, 0x20",
        0x459d0e5: "mov qword ptr [rsp], 3",
        0x459d0ed: "mov qword ptr [rsp + 8], 5",
        0x459d0fb: "@648f658",
        0x459d107: "mov qword ptr [rsp + 0x20], 6",
        0x459d110: "jmp 0x459d145",
        0x459d112: "lea rcx, [rax + 9]",
        0x459d116: "add rax, 8",
        0x459d11a: "mov qword ptr [rsp], 1",
        0x459d122: "mov qword ptr [rsp + 8], 1",
        0x459d130: "@648f6f8",
        0x459d13c: "mov qword ptr [rsp + 0x20], 2",
        0x459d14a: "@648f608",
        0x459d156: "mov qword ptr [rsp + 0x38], 0xf",
        0x459d167: "@648f680",
        0x459d178: "call 0x41af100",
        0x459d185: "mov qword ptr [rsp], 5",
        0x459d18d: "mov qword ptr [rsp + 8], 9",
        0x459d19b: "@648f8d8",
        0x459d1a7: "mov qword ptr [rsp + 0x20], 0xf",
        0x459d1b8: "@648f680",
        0x459d1c9: "call 0x41aed60",
        0x459d1d6: "lea rcx, [rax + 8]",
        0x459d1da: "lea rdx, [rax + 0x10]",
        0x459d1de: "lea rsi, [rax + 0x24]",
        0x459d1e2: "lea r8, [rax + 0x38]",
        0x459d1e6: "add rax, 0x4c",
        0x459d1ea: "mov qword ptr [rsp], 6",
        0x459d1f2: "mov qword ptr [rsp + 8], 0xa",
        0x459d200: "@648f720",
        0x459d20c: "mov qword ptr [rsp + 0x20], 0xb",
        0x459d21a: "@648f6f8",
        0x459d226: "mov qword ptr [rsp + 0x38], 0xc",
        0x459d234: "mov qword ptr [rsp + 0x48], rcx",
        0x459d239: "mov qword ptr [rsp + 0x50], 0xd",
        0x459d247: "@648f900",
        0x459d253: "mov qword ptr [rsp + 0x68], 0xe",
        0x459d261: "mov qword ptr [rsp + 0x78], rcx",
        0x459d266: "mov qword ptr [rsp + 0x80], 0xf",
        0x459d27d: "@648f680",
        0x459d291: "call 0x41afe70",
    },
    0x459c980: {
        0x459c98c: "mov rsi, qword ptr [rdi + 8]",
        0x459c990: "mov rdx, qword ptr [rdi + 0x10]",
        0x459c997: "call 0x141a8c0",
    },
    0x459c960: {
        0x459c960: "@64df538",
    },
    0x150d9e0: {
        0x150d9e0: "@64df600",
    },
    0x37bd880: {
        0x37bd88a: "lea rcx, [rdi + 0x70]",
        0x37bd893: "@64679b0",
        0x37bd89f: "mov qword ptr [rsp + 0x18], rdi",
        0x37bd8a4: "@646a808",
        0x37bd8b0: "lea rcx, [rdi + 0x7c]",
        0x37bd8b9: "@6465390",
        0x37bd8c5: "add rdi, 0x48",
        0x37bd8ce: "@646a830",
        0x37bd931: "call 0x41ad9a0",
    },
    0x3ef3a20: {
        0x3ef3a2c: "@6467e30",
        0x3ef3a38: "lea rcx, [rdi + 0x38]",
        0x3ef3a41: "@6465480",
        0x3ef3a4d: "add rdi, 0x18",
        0x3ef3a56: "@6467ef8",
        0x3ef3aa3: "call 0x41adc70",
    },
    0x430a090: {
        0x430a09c: "@6484e48",
        0x430a0a8: "add rdi, 0x20",
        0x430a0b1: "@6482800",
        0x430a0eb: "call 0x41ae280",
    },
    0x41d5950: {
        0x41d5950: "jmp 0x3c51d00",
    },
    0x3c51d00: {
        0x3c51d11: "mov rdx, qword ptr [rdi + 0x18]",
        0x3c51dc8: "mov rax, qword ptr [rdi + 0x10]",
        0x3c51dd1: "cmovae rcx, r15",
        0x3c51e51: "mov rdx, qword ptr [rdi + 8]",
        0x3c51e55: "shl rax, 5",
        0x3c51e5c: "shl r15, 5",
        0x3c51e63: "shl rcx, 5",
        0x3c51e6a: "mov esi, 2",
        0x3c51eaa: "@6476f08",
        0x3c51eb1: "@6476f58",
        0x3c51ee2: "cmp rsi, 2",
        0x3c51efc: "movups xmm0, xmmword ptr [rcx + 0x10]",
        0x3c51f00: "movups xmmword ptr [rcx], xmm0",
        0x3c51f19: "lea rax, [r13 + 0x20]",
        0x3c51f22: "lea rbp, [r13 + 0x18]",
        0x3c51fc4: "@6473ff8",
        0x3c52000: "call 0x41adc70",
    },
    0x3c5dc70: {
        0x3c5dc81: "mov rdx, qword ptr [rdi + 0x18]",
        0x3c5dd34: "mov rcx, qword ptr [rdi + 0x10]",
        0x3c5dd3d: "cmovae rax, rbx",
        0x3c5ddb9: "mov rax, qword ptr [rdi + 8]",
        0x3c5ddbd: "lea rcx, [rcx + rcx*4]",
        0x3c5ddc1: "lea rdi, [rax + rcx*8]",
        0x3c5ddc5: "lea rcx, [rbx + rbx*4]",
        0x3c5ddc9: "lea rcx, [rax + rcx*8]",
        0x3c5ddcd: "lea rdx, [rdx + rdx*4]",
        0x3c5ddd1: "lea rdx, [rax + rdx*8]",
        0x3c5ddd5: "mov esi, 2",
        0x3c5de15: "@6476cd8",
        0x3c5de1c: "@64777f0",
        0x3c5de52: "cmp rsi, 2",
        0x3c5de6c: "movups xmm0, xmmword ptr [rcx + 0x10]",
        0x3c5de70: "movups xmmword ptr [rcx], xmm0",
        0x3c5de89: "lea rax, [r13 + 0x28]",
        0x3c5de92: "mov rbp, r13",
        0x3c5df33: "@6473ff8",
        0x3c5df6f: "call 0x41adc70",
    },
    0x3657c20: {
        0x3657c27: "lea rcx, [rdi + 0x20]",
        0x3657c30: "@6467c48",
        0x3657c3c: "mov qword ptr [rsp + 0x18], rdi",
        0x3657c41: "@6467d88",
        0x3657c7b: "call 0x41ae280",
    },
    0x35c2d50: {
        0x35c2d55: "cmp byte ptr [rdi], 1",
        0x35c2d58: "jne 0x35c2dcd",
        0x35c2d5a: "mov qword ptr [rsp + 8], 1",
        0x35c2d6e: "cmp qword ptr [rsi + 0x10], 2",
        0x35c2d83: "lea rbx, [rcx + 0x18]",
        0x35c2db9: "lea rdi, [rsp + 8]",
        0x35c2dc1: "@64df538",
        0x35c2dd0: "mov qword ptr [rsp + 8], 0",
        0x35c2dd9: "mov qword ptr [rsp + 0x10], 0",
        0x35c2de7: "@64652a0",
        0x35c2df3: "mov qword ptr [rsp + 0x28], 1",
        0x35c2e06: "@64652c8",
        0x35c2e1d: "call 0x41aed60",
    },
    0x35c4530: {
        0x35c4530: "xor eax, eax",
        0x35c4535: "seto al",
        0x35c453b: "ret",
    },
    0x3c54280: {
        0x3c54291: "mov rdx, qword ptr [rdi + 0x18]",
        0x3c54348: "mov rax, qword ptr [rdi + 0x10]",
        0x3c54351: "cmovae rcx, r15",
        0x3c543d1: "mov rdx, qword ptr [rdi + 8]",
        0x3c543d5: "shl rax, 6",
        0x3c543dc: "shl r15, 6",
        0x3c543e3: "shl rcx, 6",
        0x3c543ea: "mov esi, 2",
        0x3c5442a: "@6476cd8",
        0x3c54431: "@6477138",
        0x3c54462: "cmp rsi, 2",
        0x3c5447c: "movups xmm0, xmmword ptr [rcx + 0x10]",
        0x3c54480: "movups xmmword ptr [rcx], xmm0",
        0x3c54499: "lea rax, [r13 + 0x40]",
        0x3c544a2: "mov rbp, r13",
        0x3c54543: "@6473ff8",
        0x3c5457f: "call 0x41adc70",
    },
    0x364d0d0: {
        0x364d0dc: "@6467ae0",
        0x364d0e8: "add rdi, 0x20",
        0x364d0f1: "mov qword ptr [rsp + 0x20], rcx",
        0x364d124: "call 0x41ae280",
    },
    0x3c5f6b0: {
        0x3c5f6c1: "mov rdx, qword ptr [rdi + 0x18]",
        0x3c5f774: "mov rcx, qword ptr [rdi + 0x10]",
        0x3c5f77d: "cmovae rax, rbx",
        0x3c5f7f9: "mov rax, qword ptr [rdi + 8]",
        0x3c5f7fd: "lea rcx, [rcx + rcx*4]",
        0x3c5f801: "lea rdi, [rax + rcx*4]",
        0x3c5f805: "lea rcx, [rbx + rbx*4]",
        0x3c5f809: "lea rcx, [rax + rcx*4]",
        0x3c5f80d: "lea rdx, [rdx + rdx*4]",
        0x3c5f811: "lea rdx, [rax + rdx*4]",
        0x3c5f815: "mov esi, 2",
        0x3c5f855: "@6476f08",
        0x3c5f85c: "@6476cd8",
        0x3c5f892: "cmp rsi, 2",
        0x3c5f8ac: "movups xmm0, xmmword ptr [rcx + 0x10]",
        0x3c5f8b0: "movups xmmword ptr [rcx], xmm0",
        0x3c5f8c9: "lea rax, [r13 + 0x14]",
        0x3c5f8d2: "lea rbp, [r13 + 0x14]",
        0x3c5f974: "@6473ff8",
        0x3c5f9b0: "call 0x41adc70",
    },
    0x1419df0: {
        0x1419dfe: "mov edi, 0x798",
        0x1419e03: "@64df480",
    },
    0x1419d40: {
        0x1419d45: "movzx ecx, byte ptr [rdi]",
        0x1419d6b: "mov byte ptr [rdx + rax], cl",
        0x1419d6e: "inc rax",
    },
    0x46f4560: {
        0x46f4586: "cmp qword ptr [rsi + 0x10], 2",
        0x46f458d: "mov r12, rdi",
        0x46f4590: "lea r14, [rdi + 8]",
        0x46f45b9: "mov rdi, r14",
        0x46f45bf: "@64df530",
        0x46f45c9: "mov rdi, r12",
        0x46f45cc: "add rbx, 0x18",
        0x46f45ff: "@64df5d0",
    },
    0x41f8050: {
        0x41f8050: "@64df600",
    },
    0x41d6980: {
        0x41d6980: "xor eax, eax",
        0x41d6985: "seto al",
        0x41d698b: "ret",
    },
    0x43c6a50: {
        0x43c6a5c: "@6487b08",
        0x43c6a71: "@6487b30",
        0x43c6aab: "call 0x41ae280",
    },
    0x430b920: {
        0x430b920: "xor eax, eax",
        0x430b925: "seto al",
        0x430b92b: "ret",
    },
    0x3d5e950: {
        0x3d5e950: "@64df5a0",
    },
    0x141b610: {
        0x141b61c: "mov rsi, qword ptr [rdi + 8]",
        0x141b620: "mov rdx, qword ptr [rdi + 0x10]",
        0x141b627: "call 0x141a8c0",
    },
    0x3b84cf0: {
        0x3b84cf0: "xor eax, eax",
        0x3b84cf5: "seto al",
        0x3b84cfb: "ret",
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

# cmp after adding 0x19 to 0x7fff_ffff_ffff_fff3 selects 5 by
# default. Above the threshold the index is key-(2**63+13).
table = 0x7d3ec0
for index, arm in enumerate([
    0x459d03e, 0x459d112, 0x459d09c, 0x459d0dd,
    0x459d064, 0x459d185, 0x459d1d6,
]):
    offset = int.from_bytes(read_va(image.data, table+4*index,4),"little",signed=True)
    assert table+offset == arm
    print(f"key dispatch {index} -> {arm:#x}")
