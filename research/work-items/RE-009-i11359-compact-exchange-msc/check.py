#!/usr/bin/env python3
"""Static checks of the #115 slot 58 visitor and its nested descriptors."""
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
row = bind(image.data)["slots"][58]
assert int(row["box_field"], 16) == 0x3908
assert int(row["method_0"], 16) == 0x3d25f00
print("slot 58 at +0x3908, visitor 0x3d25f00")
templates = json.loads((TRAVERSAL / "records.json").read_text(encoding="utf-8"))["templates"]
for va, stride, offset in [
    (0x3c601f0, 40, 24),
    (0x3c52c00, 56, 20),
]:
    bound, dispatch, loop = analyse(image, va, OTHER_RUNNER)
    assert {"dispatch":dispatch, "loop":loop} == templates
    assert (int(bound["stride"],16), int(bound["value_offset"],16)) == (stride, offset)
    print(f"{va:#x} verified map spans, stride {stride}, value offset {offset}")

rel = relative_relocations(image.data)
for desc, size, method in [
    (0x6478c50, 32, 0x3c601f0),
    (0x6478c78, 80, 0x35c44c0),
    (0x6478ca0, 16, 0x4514d70),
    (0x6478778, 16, 0x46f4560),
    (0x6474380, 1, 0x1419d40),
    (0x6478cc8, 16, 0x4513970),
    (0x6473ff8, 8, 0x14199b0),
    (0x6474358, 12, 0x3d5e950),
    (0x6475a48, 24, 0x4511e20),
    (0x6478cf0, 32, 0x3c52c00),
    (0x64741c8, 8, 0x141b3c0),
    (0x6476bc0, 20, 0x41f8050),
    (0x6477958, 16, 0x41d6820),
    (0x6482a08, 8, 0x4302e70),
    (0x6482a30, 1, 0x472e2d0),
    (0x64654f8, 72, 0x3d3eb80),
    (0x6465520, 1, 0x364c940),
    (0x647aeb8, 24, 0x3d6aa70),
    (0x6479f20, 8, 0x14199b0),
    (0x647a510, 16, 0x37ce6d0),
    (0x646aaa0, 8, 0x3916050),
    (0x646aac8, 8, 0x3f7a840),
    (0x64741f0, 0, 0x3b84cf0),
    (0x648ee90, 8, 0x1603ec0),
    (0x648e968, 16, 0x41d67b0),
    (0x64828c8, 8, 0x14199b0),
    (0x64828a0, 1, 0x1419d40),
    (0x648e538, 20, 0x41f8050),
    (0x648e1f0, 8, 0x14199b0),
    (0x6476f08, 20, 0x41f8050),
    (0x6476ff8, 36, 0x3d397e0),
    (0x64743d0, 21, 0x4512e70),
    (0x648e620, 20, 0x15433d0),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x64df538: 0x14199b0,
    0x64df530: 0x14199b0,
    0x64df5d0: 0x141b3c0,
    0x64df600: 0x141b9b0,
    0x64df4d0: 0x1419900,
    0x64df5a0: 0x141b1e0,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x1419900: {
        0x1419905: "movsd xmm0, qword ptr [rdi]",
        0x1419933: "add rax, 8",
        0x141992e: "movsd qword ptr [rcx + rax], xmm0",
    },
    0x3916050: {
        0x3916050: "@64df538",
    },
    0x4513970: {
        0x4513977: "cmp byte ptr [rdi + 8], 2",
        0x451397b: "jne 0x4513998",
        0x451398f: "@648e5e8",
        0x451399d: "@648e968",
        0x45139bc: "@648e5d8",
        0x45139d9: "call 0x41ae280",
    },
    0x3d25f00: {
        0x3d25f11: "lea rax, [rdi + 0x60]",
        0x3d25f1a: "@6478c50",
        0x3d25f26: "lea rax, [rdi + 0x10]",
        0x3d25f2f: "@6478c78",
        0x3d25f3b: "mov qword ptr [rsp + 0x58], rdi",
        0x3d25f40: "@6478ca0",
        0x3d25f4c: "lea rax, [rdi + 0xb0]",
        0x3d25f58: "@6478778",
        0x3d25f64: "lea rax, [rdi + 0xf4]",
        0x3d25f70: "@6474380",
        0x3d25f7f: "lea rcx, [rdi + 0xf5]",
        0x3d25f8e: "mov qword ptr [rsp + 0x90], rax",
        0x3d25f96: "lea rax, [rdi + 0xa0]",
        0x3d25fa5: "@6478cc8",
        0x3d25fb4: "lea rax, [rdi + 0xc8]",
        0x3d25fc3: "@6473ff8",
        0x3d25fd2: "lea rax, [rdi + 0xe8]",
        0x3d25fe1: "@6474358",
        0x3d25ff0: "lea rax, [rdi + 0xd0]",
        0x3d25fff: "@6475a48",
        0x3d2600e: "lea rax, [rdi + 0x80]",
        0x3d2601d: "@6478cf0",
        0x3d2602c: "add rdi, 0xc0",
        0x3d2603b: "@64741c8",
        0x3d26059: "cmp qword ptr [rsi + 0x10], 0xc",
        0x3d261f0: "add rbp, 0x10",
        0x3d261fa: "call qword ptr [rbx + 0x18]",
    },
    0x3c601f0: {
        0x3c60395: "@6476bc0",
        0x3c6039c: "@6477958",
        0x3c604b4: "@6473ff8",
        0x3c604f0: "call 0x41adc70",
    },
    0x3c52c00: {
        0x3c52da2: "@6476f08",
        0x3c52da9: "@6476ff8",
        0x3c52ec4: "@6473ff8",
        0x3c52f00: "call 0x41adc70",
    },
    0x41d6820: {
        0x41d682c: "@6482a08",
        0x41d6838: "add rdi, 8",
        0x41d6841: "@6482a30",
        0x41d687b: "call 0x41ae280",
    },
    0x472e2d0: {
        0x472e2df: "cmp byte ptr [rdi], 1",
        0x472e2e2: "jne 0x472e322",
        0x472e2e4: "mov qword ptr [rsp], 1",
        0x472e322: "mov qword ptr [rsp], 0",
        0x472e36b: "mov rdi, rsp",
        0x472e371: "@64df538",
    },
    0x35c44c0: {
        0x35c44cc: "@64654f8",
        0x35c44d8: "add rdi, 0x48",
        0x35c44e1: "@6465520",
        0x35c451b: "call 0x41ae280",
    },
    0x3d3eb80: {
        0x3d3eb87: "lea rcx, [rdi + 0x18]",
        0x3d3eb8b: "mov qword ptr [rsp + 0x38], rdi",
        0x3d3eb90: "add rdi, 0x30",
        0x3d3eb94: "@647aeb8",
        0x3d3eba5: "mov qword ptr [rsp + 0x50], rdx",
        0x3d3ebaf: "mov qword ptr [rsp + 0x60], rdx",
        0x3d3ebb4: "mov qword ptr [rsp], 3",
        0x3d3ebc4: "@6479f20",
        0x3d3ebda: "mov qword ptr [rsp + 0x20], 3",
        0x3d3ebfe: "call 0x41ae280",
    },
    0x3d6aa70: {
        0x3d6aa81: "mov rbx, qword ptr [rdi + 0x10]",
        0x3d6aac7: "mov rbp, qword ptr [r15 + 8]",
        0x3d6aad5: "@647a510",
        0x3d6ab0a: "add r15, 0x10",
        0x3d6ab66: "@6479f20",
        0x3d6ab97: "call 0x41ae280",
    },
    0x37ce6d0: {
        0x37ce6dc: "@646aaa0",
        0x37ce6e8: "add rdi, 8",
        0x37ce6f1: "@646aac8",
        0x37ce72b: "call 0x41ae280",
    },
    0x3f7a840: {
        0x3f7a84c: "@64741c8",
        0x3f7a861: "@64741f0",
        0x3f7a89b: "call 0x41ae280",
    },
    0x3b84cf0: {
        0x3b84cf0: "xor eax, eax",
        0x3b84cf5: "seto al",
        0x3b84cfb: "ret",
    },
    0x364c940: {
        0x364c94f: "cmp byte ptr [rdi], 1",
        0x364c952: "jne 0x364c992",
        0x364c954: "mov qword ptr [rsp], 1",
        0x364c992: "mov qword ptr [rsp], 0",
        0x364c9db: "mov rdi, rsp",
        0x364c9e1: "@64df538",
    },
    0x41d67b0: {
        0x41d67bc: "@64828c8",
        0x41d67c8: "add rdi, 8",
        0x41d67d1: "@64828a0",
        0x41d680b: "call 0x41ae280",
    },
    0x4511e20: {
        0x4512010: "mov rbx, qword ptr [r13]",
        0x4512020: "movzx r14d, word ptr [r13 + 0xe4]",
        0x4512144: "@648e1f0",
        0x4512175: "call 0x41ae280",
        0x4511e31: "mov r13, qword ptr [rdi + 0x10]",
        0x4511ec3: "mov rbp, qword ptr [rdi + 8]",
        0x4511eee: "lea rax, [r14 + r14*4]",
        0x4511ef2: "lea rax, [rbx + rax*4]",
        0x4511ef6: "add rax, 8",
        0x4511f0a: "@648e538",
        0x4511f3c: "movzx eax, word ptr [r13 + 0xe6]",
        0x4511f80: "mov r13, qword ptr [r13 + 0xe8]",
    },
    0x3d397e0: {
        0x3d397e7: "lea rcx, [rdi + 0xc]",
        0x3d397f0: "@64743d0",
        0x3d397fc: "mov qword ptr [rsp + 0x18], rdi",
        0x3d39801: "@6474358",
        0x3d3983b: "call 0x41ae280",
    },
    0x4512e70: {
        0x4512e77: "cmp byte ptr [rdi], 1",
        0x4512e7c: "inc rdi",
        0x4512e84: "@648e620",
        0x4512ea3: "@648e5d8",
        0x4512ebe: "@648e5e8",
        0x4512edb: "call 0x41ae280",
    },
    0x15433d0: {
        0x15433d0: "@64df600",
    },
    0x3d5e950: {
        0x3d5e950: "@64df5a0",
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
