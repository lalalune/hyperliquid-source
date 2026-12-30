#!/usr/bin/env python3
"""Static checks of the #115 slot 9 visitor and its nested descriptors."""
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
row = bind(image.data)["slots"][9]
assert int(row["box_field"], 16) == 0x3f08
assert int(row["method_0"], 16) == 0x3713f30
print("slot 9 at +0x3f08, visitor 0x3713f30")
templates = json.loads((TRAVERSAL / "records.json").read_text(encoding="utf-8"))["templates"]
for va, stride, offset in [
    (0x3c53ec0, 56, 8),
    (0x3c57710, 104, 32),
]:
    bound, dispatch, loop = analyse(image, va, OTHER_RUNNER)
    assert {"dispatch":dispatch, "loop":loop} == templates
    assert (int(bound["stride"],16), int(bound["value_offset"],16)) == (stride, offset)
    print(f"{va:#x} verified map spans, stride {stride}, value offset {offset}")

rel = relative_relocations(image.data)
for desc, size, method in [
    (0x6468e68, 32, 0x3c53ec0),
    (0x6468e90, 8, 0x44e99f0),
    (0x6468eb8, 48, 0x3714560),
    (0x6468ee0, 8, 0x141b3c0),
    (0x6468f08, 24, 0x4510ea0),
    (0x64770e8, 8, 0x44e99f0),
    (0x6477110, 48, 0x3714560),
    (0x6473ff8, 8, 0x14199b0),
    (0x6468f70, 32, 0x3c57710),
    (0x64679b0, 12, 0x3d5e950),
    (0x6477250, 32, 0x44eade0),
    (0x64773b8, 72, 0x3716580),
    (0x646a138, 32, 0x3c53380),
    (0x646a0c0, 20, 0x41f8050),
    (0x6476bc0, 20, 0x41f8050),
    (0x6477048, 8, 0x14199b0),
    (0x648e470, 32, 0x44eade0),
    (0x648e1f0, 8, 0x14199b0),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x64df530: 0x14199b0,
    0x64df600: 0x141b9b0,
    0x64df5a0: 0x141b1e0,
    0x64df5e0: 0x141bb50,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x3714560: {
        0x3714567: "mov qword ptr [rsp + 8], rdi",
        0x3714578: "add rdi, 0x20",
        0x3714581: "@64679b0",
        0x371456c: "@6468f70",
        0x37145bb: "call 0x41ae280",
    },
    0x3716580: {
        0x3716587: "mov qword ptr [rsp + 8], rdi",
        0x3716598: "lea rcx, [rdi + 0x20]",
        0x371658c: "@646a138",
        0x37165a1: "@646a0c0",
        0x37165ad: "add rdi, 0x34",
        0x37165b6: "mov qword ptr [rsp + 0x30], rcx",
        0x37165fc: "call 0x41adc70",
    },
    0x3713f30: {
        0x3714042: "call 0x41ade90",
        0x3713f3a: "mov qword ptr [rsp + 8], rdi",
        0x3713f3f: "@6468e68",
        0x3713f4b: "lea rcx, [rdi + 0x58]",
        0x3713f54: "@6468e90",
        0x3713f60: "lea rdx, [rdi + 0x20]",
        0x3713f69: "@6468eb8",
        0x3713f75: "lea rdx, [rdi + 0x60]",
        0x3713f7e: "mov qword ptr [rsp + 0x40], rcx",
        0x3713f83: "lea rcx, [rdi + 0x50]",
        0x3713f8c: "@6468ee0",
        0x3713f98: "add rdi, 0x68",
        0x3713fa1: "@6468f08",
    },
    0x3c53ec0: {
        0x3c54062: "@64770e8",
        0x3c54069: "@6477110",
        0x3c54184: "@6473ff8",
        0x3c541c0: "call 0x41adc70",
    },
    0x3c57710: {
        0x3c578b2: "@6477250",
        0x3c578b9: "@64773b8",
        0x3c579d4: "@6473ff8",
        0x3c57a10: "call 0x41adc70",
    },
    0x3c53380: {
        0x3c5352a: "@6476bc0",
        0x3c53531: "@6477048",
        0x3c53644: "@6473ff8",
        0x3c53680: "call 0x41adc70",
    },
    0x4510ea0: {
        0x4511000: "mov r13, qword ptr [r13 + 0x170]",
        0x4511090: "mov rbx, qword ptr [r13 + 0x160]",
        0x4510eb1: "mov r13, qword ptr [rdi + 0x10]",
        0x4510f21: "mov rcx, qword ptr [rdi]",
        0x4510f43: "mov rbp, qword ptr [rdi + 8]",
        0x4510f6e: "shl r14, 5",
        0x4510f72: "add rbx, r14",
        0x4510f85: "@648e470",
        0x4510fb7: "movzx eax, word ptr [r13 + 0x16a]",
        0x45110a3: "movzx r14d, word ptr [r13 + 0x168]",
        0x45110c5: "add rax, 0x178",
        0x45111c4: "@648e1f0",
        0x45111f5: "call 0x41ae280",
    },
    0x44e99f0: {
        0x44e99f0: "@64df530",
    },
    0x44eade0: {
        0x44eade0: "@64df5e0",
    },
    0x141bb50: {
        0x141bb55: "movups xmm0, xmmword ptr [rdi]",
        0x141bb58: "movups xmm1, xmmword ptr [rdi + 0x10]",
        0x141bb95: "add rcx, 0x20",
    },
    0x3d5e950: {
        0x3d5e950: "@64df5a0",
    },
    0x41f8050: {
        0x41f8050: "@64df600",
    },
    0x141b3c0: {
        0x141b3c5: "mov rcx, qword ptr [rdi]",
        0x141b3ec: "mov qword ptr [rdx + rax], rcx",
        0x141b3f0: "add rax, 8",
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
# The 32-byte innermost map has a different register allocation.
# Compare the count, dispatch, span and row blocks with slot 49.
for start,end in ((0x11,0x1f),(0x52,0x62),(0xb4,0x19b),(0x1e2,0x226)):
    left = read_va(image.data, 0x3c53380 + start, end - start)
    right = read_va(image.data, 0x4da2e60 + start, end - start)
    assert left == right, hex(start)
print("inner Address map agrees with slot 49 span arithmetic")
