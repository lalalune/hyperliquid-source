#!/usr/bin/env python3
"""Static checks of the #115 slot 6 visitor and its nested descriptors."""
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
row = bind(image.data)["slots"][6]
assert int(row["box_field"], 16) == 0x3c58
assert int(row["method_0"], 16) == 0x37b96a0
print("slot 6 at +0x3c58, visitor 0x37b96a0")
rel = relative_relocations(image.data)
for desc, size, method in [
    (0x646a380, 72, 0x46a6040),
    (0x646a3a8, 72, 0x46a3480),
    (0x648f6f8, 20, 0x41f8050),
    (0x6493570, 24, 0x3d6a0b0),
    (0x648f680, 8, 0x14199b0),
    (0x647a420, 64, 0x3716610),
    (0x6479f20, 8, 0x14199b0),
    (0x6467e30, 24, 0x141b610),
    (0x646a0c0, 20, 0x41f8050),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x64df600: 0x141b9b0,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x3716610: {
        0x3716617: "mov qword ptr [rsp + 8], rdi",
        0x3716628: "lea rcx, [rdi + 0x18]",
        0x3716631: "@646a0c0",
        0x371661c: "@6467e30",
        0x371663d: "add rdi, 0x2c",
        0x371668c: "call 0x41adc70",
    },
    0x37b96a0: {
        0x37b96a7: "mov qword ptr [rsp + 8], rdi",
        0x37b96ac: "@646a380",
        0x37b96b8: "add rdi, 0x48",
        0x37b96c1: "@646a3a8",
        0x37b96fb: "call 0x41ae280",
    },
    0x46a6040: {
        0x46a6051: "mov r13, qword ptr [rdi + 0x30]",
        0x46a6110: "mov rcx, qword ptr [rdi + 0x10]",
        0x46a6127: "mov r13, qword ptr [rdi + 8]",
        0x46a612b: "imul rbp, rcx, 0x38",
        0x46a6136: "@648f6f8",
        0x46a613d: "@6493570",
        0x46a615c: "mov qword ptr [rax + rcx], r13",
        0x46a6160: "add r13, 0x38",
        0x46a6187: "lea rax, [r13 + 0x20]",
        0x46a61dd: "mov qword ptr [rsp + 0x40], r13",
        0x46a61ec: "@648f680",
        0x46a622a: "call 0x41adc70",
    },
    0x46a3480: {
        0x46a3491: "mov r13, qword ptr [rdi + 0x30]",
        0x46a354f: "mov rcx, qword ptr [rdi + 0x10]",
        0x46a3566: "mov r13, qword ptr [rdi + 8]",
        0x46a3572: "add r13, 0x1c",
        0x46a357d: "@648f6f8",
        0x46a359c: "mov qword ptr [rax + rcx], r13",
        0x46a35a0: "mov qword ptr [rax + rcx + 8], r12",
        0x46a35ad: "add r13, 0x30",
        0x46a35c7: "lea rax, [r13 - 0x14]",
        0x46a35db: "mov qword ptr [rcx + rdx + 8], r12",
        0x46a361b: "mov qword ptr [rsp + 0x40], r13",
        0x46a362a: "@648f680",
        0x46a3668: "call 0x41adc70",
    },
    0x3d6a0b0: {
        0x3d6a0c1: "mov rbp, qword ptr [rdi + 0x10]",
        0x3d6a102: "mov r13, qword ptr [r14 + 8]",
        0x3d6a10b: "shl rbp, 6",
        0x3d6a11e: "@647a420",
        0x3d6a146: "add r13, 0x40",
        0x3d6a1a8: "@6479f20",
        0x3d6a1d9: "call 0x41ae280",
    },
    0x141b610: {
        0x141b61c: "mov rsi, qword ptr [rdi + 8]",
        0x141b620: "mov rdx, qword ptr [rdi + 0x10]",
        0x141b627: "call 0x141a8c0",
    },
    0x41f8050: {
        0x41f8050: "@64df600",
    },
    0x141b9b0: {
        0x141b9f1: "add rcx, 0x14",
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
