#!/usr/bin/env python3
"""Verify the selected-checkpoint payload decode/error edges in node #115.

Reads and disassembles the pinned ELF without executing it. The direct-call
absence check is deliberately limited to the three local FDEs listed below;
it is not a whole-binary or indirect-call xref proof.
"""
from pathlib import Path
import hashlib
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FUNCTIONS = {
    "rmp_decoder": (0x1B44F30, 0x1B463A7),
    "reader": (0x26A3610, 0x26A392C),
    "caller_loader": (0x2CC1120, 0x2CC971B),
    "metadata_version_checker": (0x595AFF0, 0x595B1A0),
    "snapshot_version_guard": (0x15A20A0, 0x15A37FE),
}
LOCAL_FUNCTIONS = ("rmp_decoder", "reader", "caller_loader")
VERSION_CHECKERS = {0x595AFF0, 0x15A20A0}
FACTS = {
    # Native RMP decode, result discrimination, and reader error adaptation.
    0x26A38AA: "call 0x1b44f30",
    0x26A38AF: "cmp byte ptr [rsp + 0x68], 9",
    0x26A38B4: "jne 0x26a38c8",
    0x26A38E6: "call 0x26a4020",
    # Selected regular-file payload read and its caller-side status branch.
    0x2CC1232: "call qword ptr [rip + 0x381f718]",
    0x2CC1238: "test al, al",
    0x2CC123A: "je 0x2cc1261",
    0x2CC1249: "call 0x26a3610",
    0x2CC1251: "test al, 1",
    0x2CC1253: "je 0x2cc15ba",
    0x2CC1279: "movabs rax, 0x8000000000000000",
    0x2CC1283: "lea rbp, [rax + 3]",
    0x2CC129C: "mov qword ptr [r15 + 0x18], rbp",
    # Classifier: sign-tagged 3 has index 1 and takes the 0x2cc1489 arm.
    0x2CC145B: "mov rax, qword ptr [rdx + 0x18]",
    0x2CC146C: "xor rcx, rsi",
    0x2CC1477: "cmovs rax, rcx",
    0x2CC147B: "lea rcx, [rax - 2]",
    0x2CC147F: "cmp rcx, 2",
    0x2CC1483: "jae 0x2cc151a",
    # Successful reader path: the sentinel also reaches the tag-3 cleanup.
    0x2CC15DE: "call 0x25d3f20",
    0x2CC15EB: "movabs rax, 0x8000000000000000",
    0x2CC15F5: "cmp rbp, rax",
    0x2CC15F8: "jne 0x2cc195d",
    0x2CC1644: "jmp 0x2cc1279",
    # Separate version checks; no linkage to the local path is inferred.
    0x595B108: "cmp rbx, rax",
    0x595B10B: "jne 0x595b112",
    0x15A2219: "cmp qword ptr [r15 + 0x10], rax",
    0x15A221D: "ja 0x15a3499",
}
SIGN = 0x8000000000000000
MASK = (1 << 64) - 1


def classifier_arm(tag):
    """Evaluate only the integer branch at 0x2cc145b..0x2cc1483."""
    value = (tag ^ SIGN) if tag & SIGN else 2
    return 0x2CC1489 if ((value - 2) & MASK) < 2 else 0x2CC151A


def main():
    data = TARGET.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        raise ValueError(f"target SHA-256 mismatch: {digest}")
    _, extents, _ = fde_extents(data)
    exact = {(row["start"], row["end"]) for row in extents}
    for name, extent in FUNCTIONS.items():
        if extent not in exact:
            raise ValueError(f"{name}: missing exact FDE {extent[0]:#x}..{extent[1]:#x}")

    section_list = sections(data)

    def body(start, end):
        matches = [s for s in section_list if s["type"] != 8 and s["flags"] & 4
                   and s["address"] <= start and end <= s["address"] + s["size"]]
        if len(matches) != 1:
            raise ValueError(f"ambiguous executable mapping for {start:#x}..{end:#x}")
        section = matches[0]
        offset = section["offset"] + start - section["address"]
        return data[offset:offset + end - start]

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoded = {}
    for name in FUNCTIONS:
        start, end = FUNCTIONS[name]
        rows = list(md.disasm(body(start, end), start))
        if not rows or rows[-1].address + rows[-1].size != end:
            raise ValueError(f"{name}: disassembly does not reach exact FDE end")
        decoded[name] = rows

    by_address = {row.address: row for rows in decoded.values() for row in rows}
    for address, expected in FACTS.items():
        row = by_address.get(address)
        actual = None if row is None else f"{row.mnemonic} {row.op_str}"
        if actual != expected:
            raise ValueError(f"{address:#x}: expected {expected!r}, got {actual!r}")

    # No direct call to either version-check FDE start occurs in the three
    # inspected local bodies. Indirect callees and their descendants remain open.
    direct_calls = {}
    for name in LOCAL_FUNCTIONS:
        targets = {int(row.op_str, 16) for row in decoded[name]
                   if row.mnemonic == "call" and row.op_str.startswith("0x")}
        overlap = targets & VERSION_CHECKERS
        if overlap:
            raise ValueError(f"{name}: unexpected direct version calls: {overlap!r}")
        direct_calls[name] = len(targets)

    if classifier_arm(SIGN | 3) != 0x2CC1489:
        raise ValueError("tag 3 does not select the recorded fallback arm")
    for other in (SIGN | 4, SIGN | 5):
        if classifier_arm(other) != 0x2CC151A:
            raise ValueError(f"classifier negative control failed for {other:#x}")

    print(f"target_sha256={digest}")
    print(f"capstone_version={cs.__version__}")
    print(f"exact_fdes={len(FUNCTIONS)} instruction_facts={len(FACTS)}")
    print("reader_decode_error -> caller_error_join -> tag_0x8000000000000003")
    print("intermediate_sentinel -> caller_error_join -> tag_0x8000000000000003")
    print("classifier_tag_3 -> 0x2cc1489")
    for name in LOCAL_FUNCTIONS:
        print(f"direct_version_calls[{name}]=0 direct_call_targets={direct_calls[name]}")
    print("unsupported_version_linkage=unresolved (local direct calls only)")
    print("native_tag_3_semantics=unresolved")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        print(f"verify: {error}", file=sys.stderr)
        raise SystemExit(1)
