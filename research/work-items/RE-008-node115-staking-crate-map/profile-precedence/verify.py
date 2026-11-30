#!/usr/bin/env python3
"""Reproduce bounded #115 registration/profile precedence evidence, statically.

This packet-specific checker does not execute the captured binary. The retained
CFG interpretation is manual; byte, instruction, relocation and FDE checks are
mechanical. Run with --write only to refresh this packet's two derived files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

ROOT = Path(__file__).resolve().parents[4]
PACKET = Path(__file__).resolve().parent
TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

EXTENTS = [
    ("c_validator_action_handler", 0x2C77640, 0x2C77BA5),
    ("c_staking_validator_lifecycle", 0x3C3D480, 0x3C3F412),
    ("c_staking_validate_profile", 0x3C3A700, 0x3C3ADF5),
    ("validator_profile_validate", 0x469B540, 0x469B725),
    ("register_active_validator", 0x4225B80, 0x4225C74),
]
WINDOWS = [
    ("action_register_guards_and_lifecycle_call", 0x2C77890, 0x2C77A4B),
    ("lifecycle_register_dispatch", 0x3C3D480, 0x3C3D4E3),
    ("lifecycle_capacity_gate", 0x3C3D5CE, 0x3C3D5F7),
    ("lifecycle_profile_then_registration", 0x3C3D83F, 0x3C3D923),
    ("lifecycle_profile_error_copy", 0x3C3DD83, 0x3C3DE48),
    ("lifecycle_return", 0x3C3F0E6, 0x3C3F0FB),
    ("profile_wrapper", 0x3C3A700, 0x3C3ADF5),
    ("primitive_profile_validation", 0x469B540, 0x469B725),
    ("active_registration", 0x4225B80, 0x4225C74),
]
# Modes check decoded operands before exact bytes, including in corruption controls.
ANCHORS = [
    ("action_lifecycle_slot", 0x2C77A3C, "ff15ce048703", "call", "rip", 0x64E7F10),
    ("register_dispatch", 0x3C3D4DD, "0f84eb000000", "je", "target", 0x3C3D5CE),
    ("capacity_bound", 0x3C3D5D3, "4881bee8000000e7030000", "cmp", "imm", 999),
    ("capacity_success", 0x3C3D5DE, "0f865b020000", "jbe", "target", 0x3C3D83F),
    ("capacity_error_tag", 0x3C3D5F0, "6641c704249600", "mov", "imm", 0x96),
    ("registration_previous_commission_none", 0x3C3D85C, "4531c9", "xor", "asm", "r9d, r9d"),
    ("profile_wrapper_call", 0x3C3D85F, "e89cceffff", "call", "target", 0x3C3A700),
    ("profile_tag_load", 0x3C3D864, "0fb7442450", "movzx", "asm", "eax, word ptr [rsp + 0x50]"),
    ("profile_success_tag", 0x3C3D869, "3da2010000", "cmp", "imm", 0x1A2),
    ("profile_failure_branch", 0x3C3D86E, "0f850f050000", "jne", "target", 0x3C3DD83),
    ("active_registration_call", 0x3C3D911, "e86a825e00", "call", "target", 0x4225B80),
    ("lifecycle_error_tag_store", 0x3C3DE3E, "6641890424", "mov", "asm", "word ptr [r12], ax"),
    ("lifecycle_error_return", 0x3C3DE43, "e99e120000", "jmp", "target", 0x3C3F0E6),
    ("primitive_profile_slot", 0x3C3A877, "ff15d3ed8a02", "call", "rip", 0x64E9650),
    ("primitive_tag_load", 0x3C3A87D, "0fb7842490000000", "movzx", "asm", "eax, word ptr [rsp + 0x90]"),
    ("primitive_success_tag", 0x3C3A885, "3da2010000", "cmp", "imm", 0x1A2),
    ("primitive_failure_branch", 0x3C3A88A, "0f85b9000000", "jne", "target", 0x3C3A949),
    ("wrapper_error_tag_store", 0x3C3A9E1, "668903", "mov", "asm", "word ptr [rbx], ax"),
    ("wrapper_error_return", 0x3C3A9E4, "e9c1030000", "jmp", "target", 0x3C3ADAA),
    ("wrapper_skip_same_validator", 0x3C3AB3D, "0f844dffffff", "je", "target", 0x3C3AA90),
    ("ip_error_tag", 0x469B5E1, "66b82f01", "mov", "imm", 0x12F),
    ("ip_failure", 0x469B5E8, "0f8500010000", "jne", "target", 0x469B6EE),
    ("name_error_tag", 0x469B5F6, "66b83001", "mov", "imm", 0x130),
    ("name_failure", 0x469B5FE, "0f86ea000000", "jbe", "target", 0x469B6EE),
    ("description_error_tag", 0x469B60F, "66b83101", "mov", "imm", 0x131),
    ("description_failure", 0x469B61A, "0f82ce000000", "jb", "target", 0x469B6EE),
    ("commission_error_tag", 0x469B624, "66b83201", "mov", "imm", 0x132),
    ("commission_bound", 0x469B628, "4881fa10270000", "cmp", "imm", 10000),
    ("commission_failure", 0x469B62F, "0f87b9000000", "ja", "target", 0x469B6EE),
    ("primitive_error_tag_store", 0x469B6EE, "668903", "mov", "asm", "word ptr [rbx], ax"),
    ("active_entry_lookup", 0x4225B98, "e8b34baaff", "call", "target", 0x3CCA750),
    ("duplicate_error_tag", 0x4225B9D, "66b89700", "mov", "imm", 0x97),
    ("duplicate_error_branch", 0x4225BA6, "0f859c000000", "jne", "target", 0x4225C48),
    ("registration_success_tag", 0x4225C3E, "66b8a201", "mov", "imm", 0x1A2),
    ("registration_tag_store", 0x4225C48, "668903", "mov", "asm", "word ptr [rbx], ax"),
]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def decode(raw, start):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    result = list(md.disasm(raw, start))
    require(sum(ins.size for ins in result) == len(raw), f"incomplete decoding at {start:#x}")
    return result


def check_instructions(read):
    """Inner semantic checks; deliberately independent of whole-file identity."""
    rows = []
    for label, va, encoded, mnemonic, mode, expected in ANCHORS:
        raw = read(va, len(bytes.fromhex(encoded)))
        insns = decode(raw, va)
        require(len(insns) == 1, f"{label}: expected one instruction")
        ins = insns[0]
        require(ins.mnemonic == mnemonic, f"{label}: expected {mnemonic}, observed {ins.mnemonic}")
        actual = ins.op_str
        if mode in ("target", "imm"):
            operand = ins.operands[0 if mode == "target" else -1]
            require(operand.type == X86_OP_IMM, f"{label}: expected immediate operand")
            actual = operand.imm
        elif mode == "rip":
            operand = ins.operands[0]
            require(operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP,
                    f"{label}: expected RIP-relative slot")
            actual = ins.address + ins.size + operand.mem.disp
        require(actual == expected, f"{label}: expected {expected!r}, observed {actual!r}")
        require(raw.hex() == encoded, f"{label}: instruction bytes differ")
        rows.append(dict(label=label, va=hex(va), bytes=encoded, mnemonic=mnemonic,
                         operands=ins.op_str, checked_operand=hex(actual) if isinstance(actual, int) else actual))
    # Both failure blocks copy the helper's AX tag without replacing it or calling
    # another helper; the success block falls through to active registration.
    for start, end, preserve_ax in [(0x3C3A949, 0x3C3A9E4, True),
                                   (0x3C3DD83, 0x3C3DE43, True),
                                   (0x3C3D874, 0x3C3D911, False)]:
        for ins in decode(read(start, end - start), start):
            require(not any(ins.group(g) for g in (capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL,
                                                   capstone.CS_GRP_RET)),
                    f"unexpected control transfer at {ins.address:#x}")
            written = {ins.reg_name(r) for r in ins.regs_access()[1]}
            require(not preserve_ax or not written.intersection({"al", "ah", "ax", "eax", "rax"}),
                    f"error tag overwritten at {ins.address:#x}")
    return rows


def controls(read):
    mutations = [
        ("invert_profile_failure_branch", 0x3C3D86E, "0f840f050000", "profile_failure_branch"),
        ("redirect_profile_call", 0x3C3D85F, "e89dceffff", "profile_wrapper_call"),
        ("alter_duplicate_error_tag", 0x4225B9D, "66b89800", "duplicate_error_tag"),
    ]
    results = []
    for name, va, encoded, expected_failure in mutations:
        replacement = bytes.fromhex(encoded)

        def mutated_read(start, length):
            # Copy only the requested bytes; neither the on-disk target nor its
            # authenticated byte buffer is changed, and no digest gate is called.
            raw = bytearray(read(start, length))
            lo, hi = max(start, va), min(start + length, va + len(replacement))
            if lo < hi:
                raw[lo - start:hi - start] = replacement[lo - va:hi - va]
            return bytes(raw)

        try:
            check_instructions(mutated_read)
        except ValueError as error:
            require(str(error).startswith(expected_failure + ":"), f"wrong control failure: {error}")
            results.append(dict(name=name, va=hex(va), mutated_bytes=encoded,
                                rejected_by="decoded_instruction_check", reason=str(error)))
        else:
            raise ValueError(f"corruption accepted: {name}")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="refresh retained derived evidence")
    args = parser.parse_args()
    require(capstone.__version__ == "5.0.7", "reproduce with Capstone 5.0.7")
    data = (ROOT / TARGET).read_bytes()
    require(len(data) == SIZE and hashlib.sha256(data).hexdigest() == SHA256, "target size/SHA-256 mismatch")
    secs = sections(data)
    text_sections = [s for s in secs if s["name"] == ".text"]
    require(len(text_sections) == 1 and text_sections[0]["flags"] & 4, "expected one executable .text")
    text = text_sections[0]

    def offset(va):
        return text["offset"] + va - text["address"]

    def read(va, size):
        require(text["address"] <= va and va + size <= text["address"] + text["size"], "outside .text")
        return data[offset(va):offset(va) + size]

    _, all_fdes = eh_frame_records(data, secs)
    fdes = []
    for name, start, end in EXTENTS:
        matches = [f for f in all_fdes if f["start"] == start]
        require(len(matches) == 1 and matches[0]["end"] == end, f"FDE extent differs: {name}")
        fdes.append(dict(inferred_name=name, **{k: hex(v) if v is not None else None
                                              for k, v in matches[0].items()}))
    relocations = []
    rela = [s for s in secs if s["name"] == ".rela.dyn"]
    require(len(rela) == 1 and rela[0]["size"] % 24 == 0, "invalid .rela.dyn")
    rela = rela[0]
    records = list(struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]))
    for slot, target in [(0x64E7F10, 0x3C3D480), (0x64E9650, 0x469B540)]:
        matches = [r for r in records if r[0] == slot]
        require(matches == [(slot, 8, target)], f"R_X86_64_RELATIVE slot differs: {slot:#x}")
        relocations.append(dict(slot=hex(slot), type="R_X86_64_RELATIVE", addend=hex(target)))
    anchors = check_instructions(read)
    negative_controls = controls(read)
    windows, lines = [], [f"node #115 SHA-256 {SHA256}", "ELF virtual addresses; Capstone 5.0.7 x86-64 Intel syntax.", "Static decoding only; names and CFG meaning are manual interpretation."]
    for name, start, end in WINDOWS:
        owners = [n for n, lo, hi in EXTENTS if lo <= start < end <= hi]
        require(len(owners) == 1, f"window is not inside one selected FDE: {name}")
        raw = read(start, end - start)
        insns = decode(raw, start)
        windows.append(dict(name=name, start=hex(start), end=hex(end), file_offset=hex(offset(start)),
                            size=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                            instructions=len(insns), containing_fde_name=owners[0]))
        lines += ["", f"[{name}] {start:#x}..{end:#x}; file offset {offset(start):#x}"]
        lines += [f"{ins.address:#x}: {ins.bytes.hex():30} {ins.mnemonic} {ins.op_str}".rstrip() for ins in insns]
    report = dict(target=dict(path=TARGET, release=115, size=SIZE, sha256=SHA256),
                  tool=dict(capstone=capstone.__version__, mode="x86-64", syntax="Intel", static_only=True),
                  coordinate_system="ELF virtual addresses; intervals are half-open",
                  fde_extents=fdes, relocations=relocations, instruction_anchors=anchors,
                  windows=windows, negative_controls=negative_controls,
                  interpretation=[
                      "Manual CFG reading: after front-end guards, Register checks count <= 999, then calls profile validation; only success reaches active registration and its duplicate tag 0x97.",
                      "Primitive profile tags 0x12f, 0x130, 0x131 and 0x132 propagate through the wrapper and lifecycle error-copy blocks before duplicate lookup.",
                      "The wrapper also has later profile-collision errors 0x133, 0x134 and 0x137; this change does not reconstruct those rules."],
                  limitations=[
                      "Mechanical checks bind selected observations, not a complete CFG or symbolic proof.",
                      "FDEs describe unwind ranges, not complete logical function boundaries or ownership.",
                      "No captured-target execution, compiled Rust byte comparison or full lifecycle equivalence is claimed."])
    outputs = {"evidence.json": json.dumps(report, indent=2) + "\n",
               "native-disassembly.txt": "\n".join(lines) + "\n"}
    for name, content in outputs.items():
        path = PACKET / name
        if args.write:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"retained {name} differs")
    print(json.dumps(dict(result="ok", target_sha256=SHA256, fde_extents=len(fdes),
                          instruction_anchors=len(anchors), windows=len(windows),
                          selected_bytes=sum(w["size"] for w in windows),
                          negative_controls=negative_controls, target_executed=False), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        print(f"profile-precedence: {error}", file=sys.stderr)
        raise SystemExit(1)
