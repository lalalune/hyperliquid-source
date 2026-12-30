#!/usr/bin/env python3
"""Static checks of the #115 slot 35 visitor and its nested descriptors."""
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
row = bind(image.data)["slots"][35]
assert int(row["box_field"], 16) == 0x4018
assert int(row["method_0"], 16) == 0x3d2a5f0
print("slot 35 at +0x4018, visitor 0x3d2a5f0")
templates = json.loads((TRAVERSAL / "records.json").read_text(encoding="utf-8"))["templates"]
for va, stride, offset in [
    (0x3c605b0, 56, 24),
]:
    bound, dispatch, loop = analyse(image, va, OTHER_RUNNER)
    assert {"dispatch":dispatch, "loop":loop} == templates
    assert (int(bound["stride"],16), int(bound["value_offset"],16)) == (stride, offset)
    print(f"{va:#x} verified map spans, stride {stride}, value offset {offset}")

rel = relative_relocations(image.data)
for desc, size, method in [
    (0x6476bc0, 20, 0x41f8050),
    (0x6477980, 32, 0x3d2a530),
    (0x6473ff8, 8, 0x14199b0),
    (0x6475a48, 24, 0x4511e20),
    (0x648e538, 20, 0x41f8050),
    (0x648e1f0, 8, 0x14199b0),
]:
    assert int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, hex(desc)
    assert rel[desc + 24] == method, hex(desc)
    print(f"descriptor {desc:#x}, size {size}, visitor {method:#x}")
for address, target in {
    0x64df600: 0x141b9b0,
}.items():
    assert rel[address] == target, hex(address)

bodies = {
    0x3d2a5f0: {
        0x3d2a60f: "cmp qword ptr [rsi + 0x10], 1",
        0x3d2a61f: "mov r12, rdi",
        0x3d2a653: "mov qword ptr [rbx + 0x10], 3",
        0x3d2a65b: "mov rdi, r12",
        0x3d2a66c: "jmp 0x3c605b0",
    },
    0x3c605b0: {
        0x3c60752: "@6476bc0",
        0x3c60759: "@6477980",
        0x3c60874: "@6473ff8",
        0x3c608b0: "call 0x41adc70",
        0x3c607e5: "call 0x37c3db0",
    },
    0x3d2a530: {
        0x3d2a537: "mov qword ptr [rsp + 8], rdi",
        0x3d2a53c: "@6475a48",
        0x3d2a548: "add rdi, 0x18",
        0x3d2a551: "@6473ff8",
        0x3d2a58b: "call 0x41ae280",
    },
    0x4511e20: {
        0x4512010: "mov rbx, qword ptr [r13]",
        0x4512020: "movzx r14d, word ptr [r13 + 0xe4]",
        0x4512042: "add rax, 0xf0",
        0x4512144: "@648e1f0",
        0x4512175: "call 0x41ae280",
        0x4511e31: "mov r13, qword ptr [rdi + 0x10]",
        0x4511ea1: "mov rcx, qword ptr [rdi]",
        0x4511eae: "test r13, r13",
        0x4511eb8: "jne 0x4512121",
        0x4511ec3: "mov rbp, qword ptr [rdi + 8]",
        0x4511eee: "lea rax, [r14 + r14*4]",
        0x4511ef2: "lea rax, [rbx + rax*4]",
        0x4511ef6: "add rax, 8",
        0x4511f0a: "@648e538",
        0x4511f3c: "movzx eax, word ptr [r13 + 0xe6]",
        0x4511f80: "mov r13, qword ptr [r13 + 0xe8]",
        0x451202b: "cmp r14w, word ptr [rbx + 0xe6]",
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
# The alternate iterator has the same normal return paths as the slot 34 tree.
def cursor(va):
    insns = image.decode(va)[2]
    return [(i.mnemonic, (int(i.op_str,16)-va if i.mnemonic.startswith("j") else i.op_str))
            for i in insns if i.address < va+0x206]
assert cursor(0x37c3db0)==cursor(0x51356d0)
print("slot 35 and slot 34 normal tree cursors agree")
