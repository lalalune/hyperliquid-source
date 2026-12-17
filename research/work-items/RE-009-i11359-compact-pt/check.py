#!/usr/bin/env python3
"""Static checks of the #115 slot 53 visitor and its nested descriptors."""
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
row = bind(image.data)["slots"][53]
assert int(row["box_field"], 16) == 0x3858
assert int(row["method_0"], 16) == 0x3d29410
print("slot 53 at +0x3858, visitor 0x3d29410")
rel = relative_relocations(image.data)
for desc, size, method in [
    (0x6479268, 24, 0x4514870),
    (0x6479290, 8, 0x3d37a50),
    (0x64792b8, 72, 0x46a2a30),
    (0x64792e0, 64, 0x3d39030),
    (0x6476f58, 8, 0x43c6a50),
    (0x648ed28, 24, 0x41f7c30),
    (0x647a0d8, 80, 0x41d64e0),
    (0x6479f20, 8, 0x14199b0),
    (0x6482918, 64, 0x3d1ebc0),
    (0x6482940, 5, 0x45139f0),
    (0x6478778, 16, 0x46f4560),
    (0x64787a0, 16, 0x45147f0),
    (0x6474020, 8, 0x4302e70),
    (0x64741c8, 8, 0x141b3c0),
    (0x648ed00, 8, 0x43c6a50),
    (0x648e330, 4, 0x15b3fd0),
    (0x648f6f8, 20, 0x41f8050),
    (0x6493250, 32, 0x3d292f0),
    (0x648f680, 8, 0x14199b0),
    (0x6479218, 8, 0x46f5500),
    (0x6479240, 8, 0x4715390),
    (0x64788e0, 8, 0x1603ec0),
    (0x64742b8, 8, 0x1419900),
    (0x6478ca0, 16, 0x4514d70),
    (0x6474380, 1, 0x1419d40),
    (0x648ee90, 8, 0x1603ec0),
    (0x6487b08, 8, 0x14199b0),
    (0x6487b30, 0, 0x430b920),
    (0x64828c8, 8, 0x14199b0),
    (0x6484b00, 0, 0x41d6980),
    (0x6484d08, 8, 0x14199b0),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x64df530: 0x14199b0,
    0x64df538: 0x14199b0,
    0x64df5d0: 0x141b3c0,
    0x64df5f0: 0x141bd00,
    0x64df600: 0x141b9b0,
    0x64df4d0: 0x1419900,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x1419900: {
        0x1419905: "movsd xmm0, qword ptr [rdi]",
        0x1419933: "add rax, 8",
        0x141992e: "movsd qword ptr [rcx + rax], xmm0",
    },
    0x4514870: {
        0x4514877: "xor ecx, ecx",
        0x4514879: "cmp rcx, qword ptr [rdi]",
        0x4514890: "@648e5e8",
        0x451487c: "jno 0x4514899",
        0x451489e: "@648ed28",
        0x45148bd: "@648e5d8",
        0x45148da: "call 0x41ae280",
    },
    0x4715390: {
        0x471539c: "@6484d08",
        0x47153b1: "@6484b00",
        0x47153eb: "call 0x41ae280",
    },
    0x3d29410: {
        0x3d2941a: "lea rcx, [rdi + 0x88]",
        0x3d29426: "@6479268",
        0x3d29432: "lea rcx, [rdi + 0xa0]",
        0x3d2943e: "@6479290",
        0x3d2944a: "lea rcx, [rdi + 0x40]",
        0x3d29453: "@64792b8",
        0x3d2945f: "mov qword ptr [rsp + 0x38], rdi",
        0x3d29464: "@64792e0",
        0x3d29470: "add rdi, 0xa8",
        0x3d2947c: "@6476f58",
        0x3d294fe: "call 0x41ad070",
    },
    0x41f7c30: {
        0x41f7c30: "jmp 0x3d67eb0",
    },
    0x3d67eb0: {
        0x3d67ec1: "mov rbx, qword ptr [rdi + 0x10]",
        0x3d67f07: "mov r13, qword ptr [r14 + 8]",
        0x3d67f1e: "@647a0d8",
        0x3d67f46: "add r13, 0x50",
        0x3d67fa8: "@6479f20",
        0x3d67fd9: "call 0x41ae280",
    },
    0x41d64e0: {
        0x41d64ec: "@6482918",
        0x41d64f8: "lea rcx, [rdi + 0x40]",
        0x41d6501: "@6482940",
        0x41d650d: "add rdi, 0x45",
        0x41d6516: "mov qword ptr [rsp + 0x30], rcx",
        0x41d655c: "call 0x41adc70",
    },
    0x3d1ebc0: {
        0x3d1ebca: "lea rcx, [rdi + 0x10]",
        0x3d1ebd3: "@6478778",
        0x3d1ebdf: "lea rcx, [rdi + 0x28]",
        0x3d1ebe8: "@6476f58",
        0x3d1ebf4: "mov qword ptr [rsp + 0x28], rdi",
        0x3d1ebf9: "@64787a0",
        0x3d1ec05: "lea rdx, [rdi + 0x30]",
        0x3d1ec0e: "@6474020",
        0x3d1ec1a: "lea rdx, [rdi + 0x20]",
        0x3d1ec23: "@64741c8",
        0x3d1ec2f: "add rdi, 0x38",
        0x3d1ec38: "mov qword ptr [rsp + 0x60], rcx",
        0x3d1ecd2: "call 0x41ade90",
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
    0x45147f0: {
        0x4514805: "@648ed00",
        0x4514824: "@648e5d8",
        0x45147f7: "cmp dword ptr [rdi], 1",
        0x45147fa: "jne 0x451482d",
        0x45147fc: "add rdi, 8",
        0x451483f: "@648e5e8",
        0x451485c: "call 0x41ae280",
    },
    0x45139f0: {
        0x45139f7: "cmp byte ptr [rdi], 1",
        0x45139fa: "jne 0x4513a2c",
        0x45139fc: "inc rdi",
        0x4513a04: "@648e330",
        0x4513a23: "@648e5d8",
        0x4513a3e: "@648e5e8",
        0x4513a5b: "call 0x41ae280",
    },
    0x15b3fd0: {
        0x15b3fe5: "mov qword ptr [rsp + 8], 0",
        0x15b4040: "@64df5f0",
        0x15b4052: "lea r14, [rbx + 0x18]",
        0x15b407e: "lea rdi, [rsp + 8]",
        0x15b4086: "@64df538",
    },
    0x141bd00: {
        0x141bd05: "mov ecx, dword ptr [rdi]",
        0x141bd2a: "mov dword ptr [rdx + rax], ecx",
        0x141bd2d: "add rax, 4",
    },
    0x3d37a50: {
        0x3d37a62: "cmp qword ptr [rsi + 0x10], 1",
        0x3d37a73: "mov rbx, qword ptr [rsi + 8]",
        0x3d37aac: "mov rsi, rbx",
        0x3d37ab6: "@64df530",
    },
    0x46a2a30: {
        0x46a2a41: "mov rbp, qword ptr [rdi + 0x30]",
        0x46a2b00: "mov r13, qword ptr [rdi + 0x10]",
        0x46a2b17: "mov rbp, qword ptr [rdi + 8]",
        0x46a2b26: "@648f6f8",
        0x46a2b2d: "@6493250",
        0x46a2b50: "add rbp, 0x40",
        0x46a2b77: "lea rax, [rbp + 0x28]",
        0x46a2bdc: "@648f680",
        0x46a2c1a: "call 0x41adc70",
    },
    0x3d292f0: {
        0x3d292ff: "@6476f58",
        0x3d2930b: "lea rcx, [rdi + 8]",
        0x3d29314: "@6479218",
        0x3d29320: "lea rcx, [rdi + 0x10]",
        0x3d29329: "@6479240",
        0x3d29335: "add rdi, 0x18",
        0x3d2933e: "mov qword ptr [rsp + 0x40], rcx",
        0x3d2939a: "call 0x41ad9a0",
    },
    0x3d39030: {
        0x3d3903a: "lea rcx, [rdi + 0x20]",
        0x3d39043: "@64788e0",
        0x3d3904f: "lea rdx, [rdi + 0x28]",
        0x3d39058: "mov qword ptr [rsp + 0x20], rcx",
        0x3d3905d: "lea rcx, [rdi + 0x30]",
        0x3d39066: "@64742b8",
        0x3d39072: "mov qword ptr [rsp + 0x38], rdi",
        0x3d39077: "@6478ca0",
        0x3d39083: "lea rdx, [rdi + 0x38]",
        0x3d3908c: "@6474380",
        0x3d39098: "add rdi, 0x10",
        0x3d390a1: "mov qword ptr [rsp + 0x60], rcx",
        0x3d3913b: "call 0x41ade90",
    },
    0x4514d70: {
        0x4514d77: "cmp dword ptr [rdi], 1",
        0x4514d7a: "jne 0x4514dad",
        0x4514d7c: "add rdi, 8",
        0x4514d85: "@648ee90",
        0x4514da4: "@648e5d8",
        0x4514dbf: "@648e5e8",
        0x4514ddc: "call 0x41ae280",
    },
    0x43c6a50: {
        0x43c6a5c: "@6487b08",
        0x43c6a71: "@6487b30",
        0x43c6aab: "call 0x41ae280",
    },
    0x46f5500: {
        0x46f550c: "@64828c8",
        0x46f5521: "@6484b00",
        0x46f555b: "call 0x41ae280",
    },
    0x41d6980: {
        0x41d6980: "xor eax, eax",
        0x41d6985: "seto al",
        0x41d698b: "ret",
    },
    0x430b920: {
        0x430b920: "xor eax, eax",
        0x430b925: "seto al",
        0x430b92b: "ret",
    },
    0x4302e70: {
        0x4302e70: "@64df538",
    },
    0x41f8050: {
        0x41f8050: "@64df600",
    },
    0x1603ec0: {
        0x1603ec0: "@64df4d0",
    },
    0x141b3c0: {
        0x141b3c5: "mov rcx, qword ptr [rdi]",
        0x141b3f0: "add rax, 8",
    },
    0x1419d40: {
        0x1419d45: "movzx ecx, byte ptr [rdi]",
        0x1419d6b: "mov byte ptr [rdx + rax], cl",
        0x1419d6e: "inc rax",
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
