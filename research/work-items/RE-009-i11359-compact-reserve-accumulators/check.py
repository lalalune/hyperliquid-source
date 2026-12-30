#!/usr/bin/env python3
"""Static checks of the #115 slot 36 visitor and its nested descriptors."""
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
row = bind(image.data)["slots"][36]
assert int(row["box_field"], 16) == 0x4038
assert int(row["method_0"], 16) == 0x430a330
print("slot 36 at +0x4038, visitor 0x430a330")
templates = json.loads((TRAVERSAL / "records.json").read_text(encoding="utf-8"))["templates"]
for va, stride, offset in [
    (0x3c69bc0, 80, 8),
]:
    bound, dispatch, loop = analyse(image, va, OTHER_RUNNER)
    assert {"dispatch":dispatch, "loop":loop} == templates
    assert (int(bound["stride"],16), int(bound["value_offset"],16)) == (stride, offset)
    print(f"{va:#x} verified map spans, stride {stride}, value offset {offset}")

rel = relative_relocations(image.data)
for desc, size, method in [
    (0x6474070, 8, 0x457d480),
    (0x6477f48, 72, 0x430a160),
    (0x6473ff8, 8, 0x14199b0),
    (0x6484e70, 8, 0x457d480),
    (0x6484e98, 8, 0x46f5500),
    (0x6482800, 8, 0x1419900),
    (0x6484ec0, 48, 0x3d2afa0),
    (0x64828c8, 8, 0x14199b0),
    (0x6484b00, 0, 0x41d6980),
    (0x64742b8, 8, 0x1419900),
    (0x64788e0, 8, 0x1603ec0),
    (0x64787f8, 12, 0x4513370),
    (0x648e1f0, 8, 0x14199b0),
    (0x648e7b0, 12, 0x3d5e950),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x64df538: 0x14199b0,
    0x64df4d0: 0x1419900,
    0x64df5a0: 0x141b1e0,
    0x6484b20: 0x41ad060,
    0x64df4f8: 0x141a020,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x1419900: {
        0x1419905: "movsd xmm0, qword ptr [rdi]",
        0x1419933: "add rax, 8",
        0x141992e: "movsd qword ptr [rcx + rax], xmm0",
    },
    0x4513370: {
        0x4513377: "cmp dword ptr [rdi], 0",
        0x4513381: "@648e7b0",
        0x45133a0: "@648e5d8",
        0x45133bb: "@648e5e8",
        0x45133d8: "call 0x41ae280",
    },
    0x430a330: {
        0x430a330: "jmp 0x3c69bc0",
    },
    0x3c69bc0: {
        0x3c69d6e: "@6474070",
        0x3c69d75: "@6477f48",
        0x3c69e84: "@6473ff8",
        0x3c69ec0: "call 0x41adc70",
    },
    0x430a160: {
        0x430a16a: "lea rcx, [rdi + 0x30]",
        0x430a173: "@6484e70",
        0x430a17f: "lea rcx, [rdi + 0x38]",
        0x430a188: "@6484e98",
        0x430a194: "lea rcx, [rdi + 0x40]",
        0x430a19d: "@6482800",
        0x430a1a9: "mov qword ptr [rsp + 0x38], rdi",
        0x430a1ae: "@6484ec0",
        0x430a211: "call 0x41ad9a0",
    },
    0x457d480: {
        0x457d480: "@64df538",
    },
    0x46f5500: {
        0x46f550c: "@64828c8",
        0x46f5521: "@6484b00",
        0x46f555b: "call 0x41ae280",
    },
    0x1603ec0: {
        0x1603ec0: "@64df4d0",
    },
    0x3d2afa0: {
        0x3d2afaa: "mov qword ptr [rsp + 8], rdi",
        0x3d2afaf: "@64742b8",
        0x3d2afbb: "lea rdx, [rdi + 8]",
        0x3d2afc4: "mov qword ptr [rsp + 0x20], rcx",
        0x3d2afc9: "lea rcx, [rdi + 0x10]",
        0x3d2afd2: "@64788e0",
        0x3d2afde: "lea rcx, [rdi + 0x20]",
        0x3d2afe7: "@64787f8",
        0x3d2aff3: "add rdi, 0x18",
        0x3d2affc: "@6473ff8",
        0x3d2b07e: "call 0x41ad070",
    },
    0x3d5e950: {
        0x3d5e950: "@64df5a0",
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
