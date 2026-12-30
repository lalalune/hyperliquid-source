#!/usr/bin/env python3
"""Static checks of the #115 slot 18 visitor and its nested descriptors."""
from pathlib import Path
import json
import sys

if not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[3]
TRAVERSAL = ROOT / "research/work-items/RE-009-node115-tracker-map-traversal"
sys.path[:0] = [str(TRAVERSAL), str(ROOT / "tools")]
from verify import Image, analyse, RUNNER, text
from freeze_snapshot_115 import read_va, relative_relocations
from abci_hash_slots_115 import bind

image = Image()
image.md.detail = True
row = bind(image.data)["slots"][18]
assert int(row["box_field"], 16) == 0x3ce8
assert int(row["method_0"], 16) == 0x5ab1260
print("slot 18 at +0x3ce8, visitor 0x5ab1260")
templates = json.loads((TRAVERSAL / "records.json").read_text(encoding="utf-8"))["templates"]
for va, stride, offset in [
    (0x4da26e0, 56, 24),
    (0x4da17e0, 56, 24),
    (0x4da2aa0, 112, 8),
    (0x4d9f260, 96, 8),
]:
    bound, dispatch, loop = analyse(image, va, RUNNER)
    assert {"dispatch":dispatch, "loop":loop} == templates
    assert (int(bound["stride"],16), int(bound["value_offset"],16)) == (stride, offset)
    print(f"{va:#x} verified map spans, stride {stride}, value offset {offset}")

rel = relative_relocations(image.data)
for desc, size, method in [
    (0x64bada0, 24, 0x4e1a740),
    (0x64badc8, 32, 0x4da26e0),
    (0x64badf0, 32, 0x4da17e0),
    (0x649cf78, 40, 0x5331460),
    (0x646efb8, 12, 0x3d5e950),
    (0x646efe0, 20, 0x41f8050),
    (0x646f008, 8, 0x3916030),
    (0x649a790, 20, 0x41f8050),
    (0x649cb50, 32, 0x4da2aa0),
    (0x649ca88, 32, 0x4d9f260),
    (0x649c8d0, 8, 0x3916030),
    (0x649cb78, 104, 0x5ab0ef0),
    (0x649c8f8, 88, 0x5ab1450),
    (0x649a6f0, 8, 0x14199b0),
    (0x64bac98, 20, 0x41f8050),
    (0x64bacc0, 40, 0x5ab17d0),
    (0x64bace8, 8, 0x14199b0),
    (0x64bad10, 12, 0x3d5e950),
    (0x64bad38, 8, 0x58295f0),
    (0x64bad60, 8, 0x5106b40),
    (0x64bae18, 16, 0x5ab1340),
    (0x64bab58, 1, 0x1419d40),
    (0x64bae58, 8, 0x457d480),
    (0x64bae80, 1, 0x150d5b0),
    (0x64baea8, 8, 0x1603ec0),
    (0x64b6fe0, 8, 0x4d3f290),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x64df600: 0x141b9b0,
    0x64df5a0: 0x141b1e0,
    0x64df530: 0x14199b0,
    0x64df538: 0x14199b0,
    0x64df4d0: 0x1419900,
    0x64df4f0: 0x1419d40,
    0x64df5d0: 0x141b3c0,
    0x64df4f8: 0x141a020,
    0x64bace0: 0x5ab1760,
    0x649cb98: 0x5ab0e80,
    0x649c918: 0x5ab13f0,
    0x64b7000: 0x4d3e630,
    0x64baea0: 0x150d560,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x3916030: {
        0x3916030: "@64df530",
    },
    0x5331460: {
        0x5331467: "lea rcx, [rdi + 8]",
        0x5331470: "@646efb8",
        0x5331485: "@646efe0",
        0x5331491: "mov qword ptr [rsp + 0x28], rdi",
        0x5331496: "@646f008",
        0x533147c: "lea rcx, [rdi + 0x14]",
        0x53314e3: "call 0x41adc70",
    },
    0x5829540: {
        0x5829599: "@64df5d0",
        0x58295b5: "@64df4f8",
        0x58295d3: "call 0x4ff2800",
    },
    0x5ab1260: {
        0x5ab1267: "mov qword ptr [rsp + 8], rdi",
        0x5ab126c: "@64bada0",
        0x5ab1278: "lea rcx, [rdi + 0x18]",
        0x5ab1281: "@64badc8",
        0x5ab128d: "add rdi, 0x38",
        0x5ab1296: "@64badf0",
        0x5ab12e3: "call 0x4e1bea0",
    },
    0x4e1a740: {
        0x4e1a74e: "mov rbx, qword ptr [rdi + 0x10]",
        0x4e1a78e: "mov r15, qword ptr [r14 + 8]",
        0x4e1a7b2: "@649cf78",
        0x4e1a7d6: "add r15, 0x28",
        0x4e1a8e9: "@64df538",
    },
    0x4da26e0: {
        0x4da2882: "@649a790",
        0x4da2889: "@649cb50",
        0x4da29a4: "@649a6f0",
    },
    0x4da17e0: {
        0x4da1982: "@649a790",
        0x4da1989: "@649ca88",
        0x4da1aa4: "@649a6f0",
    },
    0x4da2aa0: {
        0x4da2c42: "@649c8d0",
        0x4da2c49: "@649cb78",
        0x4da2d64: "@649a6f0",
    },
    0x4d9f260: {
        0x4d9f40e: "@649c8d0",
        0x4d9f415: "@649c8f8",
        0x4d9f524: "@649a6f0",
    },
    0x5ab0ef0: {
        0x5ab0efa: "lea rcx, [rdi + 0x54]",
        0x5ab0f03: "@64bac98",
        0x5ab0f0f: "mov qword ptr [rsp + 0x18], rdi",
        0x5ab0f14: "@64bacc0",
        0x5ab0f20: "lea rcx, [rdi + 0x28]",
        0x5ab0f29: "@64bace8",
        0x5ab0f35: "lea rdx, [rdi + 0x48]",
        0x5ab0f3e: "@64bad10",
        0x5ab0f4a: "lea rdx, [rdi + 0x30]",
        0x5ab0f53: "@64bad38",
        0x5ab0f5f: "lea rdx, [rdi + 0x38]",
        0x5ab0f68: "@64bad60",
        0x5ab0f74: "add rdi, 0x40",
        0x5ab0f7d: "mov qword ptr [rsp + 0x70], rcx",
        0x5ab1036: "call 0x4e1b630",
    },
    0x5ab1450: {
        0x5ab145a: "lea rcx, [rdi + 0x40]",
        0x5ab1463: "@64bac98",
        0x5ab146f: "mov qword ptr [rsp + 0x18], rdi",
        0x5ab1474: "@64bae18",
        0x5ab1480: "lea rcx, [rdi + 0x10]",
        0x5ab1489: "@64bacc0",
        0x5ab1495: "add rdi, 0x38",
        0x5ab149e: "@64bace8",
        0x5ab1501: "call 0x4e1aea0",
    },
    0x5ab17d0: {
        0x5ab17da: "lea rcx, [rdi + 0x20]",
        0x5ab17e3: "@64bab58",
        0x5ab17ef: "lea rdx, [rdi + 0x21]",
        0x5ab17f8: "mov qword ptr [rsp + 0x20], rcx",
        0x5ab17fd: "mov qword ptr [rsp + 0x28], rdi",
        0x5ab1802: "@64bae58",
        0x5ab180e: "lea rcx, [rdi + 0x22]",
        0x5ab1817: "@64bae80",
        0x5ab1823: "lea rcx, [rdi + 8]",
        0x5ab182c: "@64bad38",
        0x5ab1838: "lea rcx, [rdi + 0x10]",
        0x5ab1841: "@64baea8",
        0x5ab184d: "add rdi, 0x18",
        0x5ab1856: "@64b6fe0",
        0x5ab1916: "call 0x4e1b630",
    },
    0x5ab1340: {
        0x5ab136d: "lea r15, [rdi + 8]",
        0x5ab1396: "mov rdi, r15",
        0x5ab139c: "@64df4f0",
        0x5ab13a6: "mov rdi, r14",
        0x5ab13d3: "call 0x5829540",
    },
    0x150d560: {
        0x150d58c: "mov qword ptr [rbx + 0x10], 1",
    },
    0x150d5b0: {
        0x150d5bf: "cmp byte ptr [rdi], 1",
        0x150d5c4: "mov qword ptr [rsp], 1",
        0x150d5e2: "mov qword ptr [rsp], 0",
        0x150d629: "@64df538",
    },
    0x4d3f290: {
        0x4d3f2a3: "cmp qword ptr [rdi], 0",
        0x4d3f2fc: "call 0x5829540",
        0x4d3f335: "@459280",
        0x4d3f383: "@459348",
        0x4d3f38d: "@64df538",
    },
    0x58295f0: {
        0x5829649: "@64df530",
        0x5829665: "@64df4f8",
        0x5829683: "call 0x4ff2800",
    },
    0x5106b40: {
        0x5106b99: "@64df530",
        0x5106bb8: "call 0x57ba3f0",
        0x5106bd5: "call 0x4d3f7f0",
    },
    0x57ba3f0: {
        0x57ba3f0: "@64df4f8",
    },
    0x4e1b630: {
        0x4e1b64b: "cmp qword ptr [rdi + 0x10], 7",
    },
    0x5ab1760: {
        0x5ab17a7: "mov qword ptr [rbx + 0x10], 7",
    },
    0x5ab0e80: {
        0x5ab0ec7: "mov qword ptr [rbx + 0x10], 7",
    },
    0x5ab13f0: {
        0x5ab1428: "mov qword ptr [rbx + 0x10], 4",
    },
    0x457d480: {
        0x457d480: "@64df538",
    },
    0x3d5e950: {
        0x3d5e950: "@64df5a0",
    },
    0x1603ec0: {
        0x1603ec0: "@64df4d0",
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
for ptr, value in [(0x459280, 1), (0x459348, 0)]:
    assert int.from_bytes(read_va(image.data, ptr, 8), "little") == value
for va in (0x4ff2800, 0x4d3f7f0):
    assert read_va(image.data, va, 12).hex() == "31c0483b060f90c0c0e002c3"
print("zero and one markers and two no-write siblings")
