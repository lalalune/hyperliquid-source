#!/usr/bin/env python3
"""Static checks of the #115 slot 48 visitor and its nested descriptors."""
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
row = bind(image.data)["slots"][48]
assert int(row["box_field"], 16) == 0x37f0
assert int(row["method_0"], 16) == 0x3b84a10
print("slot 48 at +0x37f0, visitor 0x3b84a10")
templates = json.loads((TRAVERSAL / "records.json").read_text(encoding="utf-8"))["templates"]
for va, stride, offset in [
    (0x3c5d130, 48, 24),
]:
    bound, dispatch, loop = analyse(image, va, OTHER_RUNNER)
    assert {"dispatch":dispatch, "loop":loop} == templates
    assert (int(bound["stride"],16), int(bound["value_offset"],16)) == (stride, offset)
    print(f"{va:#x} verified map spans, stride {stride}, value offset {offset}")

rel = relative_relocations(image.data)
for desc, size, method in [
    (0x6467a90, 32, 0x3c5d130),
    (0x6467ab8, 16, 0x4514cf0),
    (0x6465430, 16, 0x46f4560),
    (0x6476bc0, 20, 0x41f8050),
    (0x6477778, 24, 0x364cba0),
    (0x6473ff8, 8, 0x14199b0),
    (0x64679b0, 12, 0x3d5e950),
    (0x64679d8, 8, 0x1419900),
    (0x648ee68, 8, 0x1419900),
    (0x648e1f0, 8, 0x14199b0),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x64df600: 0x141b9b0,
    0x64df5a0: 0x141b1e0,
    0x64df530: 0x14199b0,
    0x64df5d0: 0x141b3c0,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x1419900: {
        0x1419905: "movsd xmm0, qword ptr [rdi]",
        0x1419933: "add rax, 8",
        0x141992e: "movsd qword ptr [rcx + rax], xmm0",
    },
    0x3b84a10: {
        0x3b84a22: "cmp qword ptr [rsi + 0x10], 1",
        0x3b84a4b: "call 0x364cef0",
        0x3b84a6e: "call 0x364d040",
    },
    0x364cef0: {
        0x364cf24: "mov qword ptr [rbx + 0x10], 3",
    },
    0x364d040: {
        0x364d047: "lea rcx, [rdi + 0x10]",
        0x364d050: "@6467a90",
        0x364d05c: "mov qword ptr [rsp + 0x18], rdi",
        0x364d061: "@6467ab8",
        0x364d06d: "add rdi, 0x30",
        0x364d076: "@6465430",
        0x364d0c3: "call 0x41adc70",
    },
    0x3c5d130: {
        0x3c5d2de: "@6476bc0",
        0x3c5d2e5: "@6477778",
        0x3c5d365: "call 0x37c3960",
        0x3c5d3f4: "@6473ff8",
        0x3c5d430: "call 0x41adc70",
    },
    0x364cba0: {
        0x364cba7: "lea rcx, [rdi + 8]",
        0x364cbb0: "@64679b0",
        0x364cbbc: "mov qword ptr [rsp + 0x18], rdi",
        0x364cbc1: "@64679d8",
        0x364cbfb: "call 0x41ae280",
    },
    0x4514cf0: {
        0x4514cf7: "cmp dword ptr [rdi], 1",
        0x4514cfa: "jne 0x4514d2d",
        0x4514cfc: "add rdi, 8",
        0x4514d05: "@648ee68",
        0x4514d24: "@648e5d8",
        0x4514d3f: "@648e5e8",
        0x4514d5c: "call 0x41ae280",
    },
    0x46f4560: {
        0x46f4590: "lea r14, [rdi + 8]",
        0x46f45bf: "@64df530",
        0x46f45ff: "@64df5d0",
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
for ptr,value in [(0x648e5d8,1),(0x648e5e8,0)]:
    assert rel[ptr+8] == 0x648e1f0
    assert int.from_bytes(read_va(image.data,rel[ptr],8),"little") == value
print("option words 1 and 0")
# The alternate iterator has the same normal return paths as the slot 19 tree.
def cursor(va):
    insns = image.decode(va)[2]
    return [(i.mnemonic, (int(i.op_str,16)-va if i.mnemonic.startswith("j") else i.op_str))
            for i in insns if i.address < va+0x1ea]
assert cursor(0x37c3960)==cursor(0x5133d90)
print("slot 48 and slot 19 normal tree cursors agree")
