#!/usr/bin/env python3
"""Static checks of the #115 slot 22 visitor and its nested descriptors."""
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
row = bind(image.data)["slots"][22]
assert int(row["box_field"], 16) == 0x3fc8
assert int(row["method_0"], 16) == 0x3917e00
print("slot 22 at +0x3fc8, visitor 0x3917e00")
templates = json.loads((TRAVERSAL / "records.json").read_text(encoding="utf-8"))["templates"]
for va, stride, offset in [
    (0x3c6c140, 40, 8),
]:
    bound, dispatch, loop = analyse(image, va, OTHER_RUNNER)
    assert {"dispatch":dispatch, "loop":loop} == templates
    assert (int(bound["stride"],16), int(bound["value_offset"],16)) == (stride, offset)
    print(f"{va:#x} verified map spans, stride {stride}, value offset {offset}")

rel = relative_relocations(image.data)
for desc, size, method in [
    (0x6478038, 32, 0x45137f0),
    (0x648e8f0, 32, 0x3916a90),
    (0x646ed28, 8, 0x4305db0),
    (0x646ed50, 24, 0x3d69a40),
    (0x64828c8, 8, 0x14199b0),
    (0x6484b00, 0, 0x41d6980),
    (0x647a380, 24, 0x39169d0),
    (0x6479f20, 8, 0x14199b0),
    (0x646ecd8, 16, 0x4514af0),
    (0x646ed00, 8, 0x3f7a8b0),
    (0x648e2e0, 8, 0x3916030),
    (0x64741c8, 8, 0x141b3c0),
    (0x6474218, 0, 0x3b84cf0),
    (0x648e1f0, 8, 0x14199b0),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x6474238: 0x41ad060,
    0x64df530: 0x14199b0,
    0x6484b20: 0x41ad060,
    0x64df4f8: 0x141a020,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x3916030: {
        0x3916030: "@64df530",
    },
    0x45137f0: {
        0x4513810: "@648e5e8",
        0x45137f7: "xor ecx, ecx",
        0x45137f9: "cmp rcx, qword ptr [rdi]",
        0x45137fc: "jno 0x4513819",
        0x451381e: "@648e8f0",
        0x451383d: "@648e5d8",
        0x451385a: "call 0x41ae280",
    },
    0x3916a90: {
        0x3916a97: "lea rcx, [rdi + 0x18]",
        0x3916aa0: "@646ed28",
        0x3916aac: "mov qword ptr [rsp + 0x18], rdi",
        0x3916ab1: "@646ed50",
        0x3916aeb: "call 0x41ae280",
    },
    0x4305db0: {
        0x4305dbc: "@64828c8",
        0x4305dd1: "@6484b00",
        0x4305e0b: "call 0x41ae280",
    },
    0x3d69a40: {
        0x3d69a51: "mov rbx, qword ptr [rdi + 0x10]",
        0x3d69a92: "mov r13, qword ptr [r14 + 8]",
        0x3d69ab6: "@647a380",
        0x3d69ad6: "add r13, 0x18",
        0x3d69b38: "@6479f20",
        0x3d69b69: "call 0x41ae280",
    },
    0x39169d0: {
        0x39169dc: "@646ecd8",
        0x39169e8: "add rdi, 0x10",
        0x39169f1: "@646ed00",
        0x3916a2b: "call 0x41ae280",
    },
    0x4514af0: {
        0x4514af7: "cmp dword ptr [rdi], 1",
        0x4514afa: "jne 0x4514b2d",
        0x4514afc: "add rdi, 8",
        0x4514b05: "@648e2e0",
        0x4514b24: "@648e5d8",
        0x4514b3f: "@648e5e8",
        0x4514b5c: "call 0x41ae280",
    },
    0x3f7a8b0: {
        0x3f7a8bc: "@64741c8",
        0x3f7a8d1: "@6474218",
        0x3f7a90b: "call 0x41ae280",
    },
    0x141b3c0: {
        0x141b3c5: "mov rcx, qword ptr [rdi]",
        0x141b3ec: "mov qword ptr [rdx + rax], rcx",
        0x141b3f0: "add rax, 8",
    },
    0x41ad060: {
        0x41ad060: "@64df4f8",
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
for address in (0x3b84cf0,0x41d6980):
    assert read_va(image.data,address,12).hex() == "31c0483b060f90c0c0e002c3"
print("two no-write visitors")
