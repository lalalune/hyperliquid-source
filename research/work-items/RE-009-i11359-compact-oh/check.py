#!/usr/bin/env python3
"""Static checks of the #115 slot 52 visitor and its nested descriptors."""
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
row = bind(image.data)["slots"][52]
assert int(row["box_field"], 16) == 0x3d78
assert int(row["method_0"], 16) == 0x57b9ea0
print("slot 52 at +0x3d78, visitor 0x57b9ea0")
templates = json.loads((TRAVERSAL / "records.json").read_text(encoding="utf-8"))["templates"]
for va, stride, offset in [

]:
    bound, dispatch, loop = analyse(image, va, OTHER_RUNNER)
    assert {"dispatch":dispatch, "loop":loop} == templates
    assert (int(bound["stride"],16), int(bound["value_offset"],16)) == (stride, offset)
    print(f"{va:#x} verified map spans, stride {stride}, value offset {offset}")

rel = relative_relocations(image.data)
for desc, size, method in [
    (0x64b0310, 40, 0x4e1a9b0),
    (0x647a600, 96, 0x3d3eaf0),
    (0x6479f20, 8, 0x14199b0),
    (0x647acd8, 32, 0x391baa0),
    (0x646aa78, 8, 0x14199b0),
    (0x646efb8, 12, 0x3d5e950),
    (0x646aac8, 8, 0x3f7a840),
    (0x64741c8, 8, 0x141b3c0),
    (0x64741f0, 0, 0x3b84cf0),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x6474210: 0x41ad060,
    0x64df5a0: 0x141b1e0,
    0x64df4f8: 0x141a020,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x57b9ea0: {
        0x57b9ebb: "mov r12, qword ptr [rdi + 0x18]",
        0x57b9f33: "mov rcx, qword ptr [rdi]",
        0x57b9f36: "mov rax, qword ptr [rdi + 0x10]",
        0x57b9f3f: "cmovae rdx, rcx",
        0x57b9f43: "sub rax, rdx",
        0x57b9f52: "ja 0x57b9f60",
        0x57b9f60: "mov r14, qword ptr [rdi + 8]",
        0x57b9f99: "add r12, 0x28",
        0x57b9f9d: "@64b0310",
    },
    0x3d6b420: {
        0x3d6b431: "mov rbx, qword ptr [rdi + 0x10]",
        0x3d6b472: "mov r13, qword ptr [r14 + 8]",
        0x3d6b495: "@647a600",
        0x3d6b4b6: "add r13, 0x60",
        0x3d6b518: "@6479f20",
        0x3d6b549: "call 0x41ae280",
    },
    0x3d3eaf0: {
        0x3d3eaf7: "lea rcx, [rdi + 0x20]",
        0x3d3eafb: "mov qword ptr [rsp + 0x38], rdi",
        0x3d3eb00: "add rdi, 0x40",
        0x3d3eb04: "@647acd8",
        0x3d3eb24: "mov qword ptr [rsp], 3",
        0x3d3eb34: "@646aa78",
        0x3d3eb4a: "mov qword ptr [rsp + 0x20], 3",
        0x3d3eb6e: "call 0x41ae280",
    },
    0x391baa0: {
        0x391baa7: "lea rcx, [rdi + 0x10]",
        0x391bab0: "@646efb8",
        0x391babc: "mov qword ptr [rsp + 0x18], rdi",
        0x391bac1: "@646aac8",
        0x391bacd: "add rdi, 8",
        0x391bad6: "mov qword ptr [rsp + 0x30], rcx",
        0x391bb1c: "call 0x41adc70",
    },
    0x3d5e950: {
        0x3d5e950: "@64df5a0",
    },
    0x3f7a840: {
        0x3f7a84c: "@64741c8",
        0x3f7a858: "add rdi, 8",
        0x3f7a861: "@64741f0",
        0x3f7a89b: "call 0x41ae280",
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
for address in (0x3b84cf0,0x41d6980):
    assert read_va(image.data,address,12).hex() == "31c0483b060f90c0c0e002c3"
print("two no-write visitors")
