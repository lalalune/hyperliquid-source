#!/usr/bin/env python3
"""Reproduce selected #115 profile-conflict and signer-retirement observations.

Static parsing/disassembly only. The checker authenticates observations and
attacks its decoded checks; it is not an emulator or complete CFG proof.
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
    ("profile_wrapper", 0x3C3A700, 0x3C3ADF5),
    ("primitive_profile", 0x469B540, 0x469B725),
    ("validator_lifecycle", 0x3C3D480, 0x3C3F412),
    ("retire_signer", 0x3C36BA0, 0x3C374DD),
    ("profile_map_insert", 0x3CDD700, 0x3CDDD4A),
    ("profile_ring_search", 0x4554CB0, 0x4554E77),
    ("profile_ring_insert", 0x4549EA0, 0x4549FDE),
    ("profile_tree_next", 0x37C8560, 0x37C877C),
    ("retired_ring_search", 0x455A9E0, 0x455ABA7),
    ("staking_serializer", 0x3D30D90, 0x3D3144E),
    ("retired_field_serializer", 0x3D32C00, 0x3D32D1E),
    ("action_error_display", 0x46EF710, 0x46F312F),
]
WINDOWS = [
    ("profile_wrapper", 0x3C3A700, 0x3C3ADF5),
    ("primitive_profile", 0x469B540, 0x469B725),
    ("register_profile_call", 0x3C3D83F, 0x3C3D874),
    ("register_profile_insert", 0x3C3D930, 0x3C3D974),
    ("unregister_retirement_call", 0x3C3E76B, 0x3C3E794),
    ("change_old_signer_capture", 0x3C3E062, 0x3C3E07A),
    ("change_validation_write_and_retirement", 0x3C3E7C2, 0x3C3EA53),
    ("retirement_helper", 0x3C36BA0, 0x3C374DD),
    ("profile_map_insert", 0x3CDD700, 0x3CDDD4A),
    ("profile_ring_search", 0x4554CB0, 0x4554E77),
    ("profile_ring_insert", 0x4549EA0, 0x4549FDE),
    ("profile_tree_next", 0x37C8560, 0x37C877C),
    ("retired_ring_search", 0x455A9E0, 0x455ABA7),
    ("retired_field_connection", 0x3D31163, 0x3D31177),
    ("retired_field_serializer", 0x3D32C00, 0x3D32D1E),
    ("error_display_dispatch", 0x46EF710, 0x46EF727),
    ("ip_error_display", 0x46F03E4, 0x46F0401),
    ("signer_error_display", 0x46F0597, 0x46F05B4),
    ("cross_key_error_display", 0x46F0645, 0x46F0662),
]
# Explicit expected decoded operands come before byte equality checks.
ANCHORS = [
    ("candidate_owner_argument", 0x3C3A717, "4989cf", "mov", "asm", "r15, rcx"),
    ("private_ip_exemption_getter", 0x3C3A776, "ff156cb48a02", "call", "rip", 0x64E5BE8),
    ("exempt_member_true", 0x3C3A841, "b001", "mov", "imm", 1),
    ("exemption_argument", 0x3C3A85E, "0fb6d0", "movzx", "asm", "edx, al"),
    ("primitive_call", 0x3C3A877, "ff15d3ed8a02", "call", "rip", 0x64E9650),
    ("primitive_result", 0x3C3A885, "3da2010000", "cmp", "imm", 0x1A2),
    ("primitive_failure", 0x3C3A88A, "0f85b9000000", "jne", "target", 0x3C3A949),
    ("primitive_exemption_or_global", 0x469B5DE, "4408ca", "or", "asm", "dl, r9b"),
    ("registered_profiles", 0x3C3A906, "498b86d0000000", "mov", "asm", "rax, qword ptr [r14 + 0xd0]"),
    ("candidate_signer_pointer", 0x3C3AA79, "4c8dac24cc000000", "lea", "asm", "r13, [rsp + 0xcc]"),
    ("candidate_ip", 0x3C3AA81, "448bb424c8000000", "mov", "asm", "r14d, dword ptr [rsp + 0xc8]"),
    ("next_ring_row", 0x3C3AAD2, "488d4870", "lea", "asm", "rcx, [rax + 0x70]"),
    ("ring_profile_value", 0x3C3AADB, "488d5018", "lea", "asm", "rdx, [rax + 0x18]"),
    ("next_tree_row", 0x3C3AAF3, "e868dab8ff", "call", "target", 0x37C8560),
    ("rows_exhausted", 0x3C3AAFB, "0f8410010000", "je", "target", 0x3C3AC11),
    ("row_owner_first16", 0x3C3AB01, "f30f6f00", "movdqu", "asm", "xmm0, xmmword ptr [rax]"),
    ("row_owner_tail4", 0x3C3AB0E, "8b4010", "mov", "asm", "eax, dword ptr [rax + 0x10]"),
    ("candidate_owner_first16", 0x3C3AB18, "f3410f6f0f", "movdqu", "asm", "xmm1, xmmword ptr [r15]"),
    ("candidate_owner_tail4", 0x3C3AB22, "66410f6e5f10", "movd", "asm", "xmm3, dword ptr [r15 + 0x10]"),
    ("self_row_equality_mask", 0x3C3AB38, "3dffff0000", "cmp", "imm", 0xFFFF),
    ("skip_self_row", 0x3C3AB3D, "0f844dffffff", "je", "target", 0x3C3AA90),
    ("candidate_signer_first16", 0x3C3AB43, "f3410f6f4500", "movdqu", "asm", "xmm0, xmmword ptr [r13]"),
    ("candidate_signer_tail4", 0x3C3AB52, "66410f6e5510", "movd", "asm", "xmm2, dword ptr [r13 + 0x10]"),
    ("cross_key_tag", 0x3C3AB6D, "66b83701", "mov", "imm", 0x137),
    ("signer_equals_other_owner", 0x3C3AB77, "0f846f010000", "je", "target", 0x3C3ACEC),
    ("other_signer_first16", 0x3C3AB7D, "f30f6f423c", "movdqu", "asm", "xmm0, xmmword ptr [rdx + 0x3c]"),
    ("other_signer_tail4", 0x3C3AB8B, "8b4a4c", "mov", "asm", "ecx, dword ptr [rdx + 0x4c]"),
    ("owner_against_other_signer", 0x3C3AB95, "f3410f6f0f", "movdqu", "asm", "xmm1, xmmword ptr [r15]"),
    ("owner_equals_other_signer", 0x3C3ABBB, "0f842b010000", "je", "target", 0x3C3ACEC),
    ("compare_ip", 0x3C3ABC1, "44397238", "cmp", "asm", "dword ptr [rdx + 0x38], r14d"),
    ("ip_collision", 0x3C3ABC5, "0f841d010000", "je", "target", 0x3C3ACE8),
    ("compare_signer_first16", 0x3C3ABD3, "f30f6f8c24cc000000", "movdqu", "asm", "xmm1, xmmword ptr [rsp + 0xcc]"),
    ("compare_signer_tail4", 0x3C3ABE5, "660f6e9424dc000000", "movd", "asm", "xmm2, dword ptr [rsp + 0xdc]"),
    ("different_signer_next_row", 0x3C3ABFF, "0f858bfeffff", "jne", "target", 0x3C3AA90),
    ("same_signer_error", 0x3C3AC05, "e9f4000000", "jmp", "target", 0x3C3ACFE),
    ("retired_collection", 0x3C3AC20, "483987e8010000", "cmp", "asm", "qword ptr [rdi + 0x1e8], rax"),
    ("retired_tree_key_width", 0x3C3AC89, "ba14000000", "mov", "imm", 20),
    ("retired_tree_key_argument", 0x3C3AC8E, "4c89ef", "mov", "asm", "rdi, r13"),
    ("retired_tree_hit", 0x3C3ACBE, "0f84f8000000", "je", "target", 0x3C3ADBC),
    ("ip_error_tag", 0x3C3ACE8, "66b83301", "mov", "imm", 0x133),
    ("signer_error_tag", 0x3C3ACFE, "66b83401", "mov", "imm", 0x134),
    ("retired_ring_argument", 0x3C3AD48, "4c89ee", "mov", "asm", "rsi, r13"),
    ("retired_ring_lookup", 0x3C3AD4B, "e890fc9100", "call", "target", 0x455A9E0),
    ("retired_ring_hit", 0x3C3AD53, "7467", "je", "target", 0x3C3ADBC),
    ("retired_error_tag", 0x3C3ADBC, "66c7033401", "mov", "imm", 0x134),
    ("register_wrapper", 0x3C3D85F, "e89cceffff", "call", "target", 0x3C3A700),
    ("register_profile_map", 0x3C3D935, "498db424d0000000", "lea", "asm", "rsi, [r12 + 0xd0]"),
    ("register_profile_insert", 0x3C3D96F, "e88cfd0900", "call", "target", 0x3CDD700),
    ("unregister_old_signer_argument", 0x3C3E76E, "488d942400030000", "lea", "asm", "rdx, [rsp + 0x300]"),
    ("unregister_retire", 0x3C3E77B, "e82084ffff", "call", "target", 0x3C36BA0),
    ("capture_old_signer_first16", 0x3C3E062, "f30f6f453c", "movdqu", "asm", "xmm0, xmmword ptr [rbp + 0x3c]"),
    ("capture_old_signer_tail4", 0x3C3E070, "8b454c", "mov", "asm", "eax, dword ptr [rbp + 0x4c]"),
    ("change_wrapper", 0x3C3E884, "e877beffff", "call", "target", 0x3C3A700),
    ("change_wrapper_failure", 0x3C3E893, "0f85ba010000", "jne", "target", 0x3C3EA53),
    ("unmodeled_protection_guard", 0x3C3E959, "ff15a1958a02", "call", "rip", 0x64E7F00),
    ("unmodeled_protection_error", 0x3C3E95F, "66b95501", "mov", "imm", 0x155),
    ("unmodeled_protection_failure", 0x3C3E96A, "0f8417070000", "je", "target", 0x3C3F087),
    ("change_profile_insert", 0x3C3E9BC, "e83fed0900", "call", "target", 0x3CDD700),
    ("new_signer_tail4", 0x3C3EA05, "660f6e8c2450020000", "movd", "asm", "xmm1, dword ptr [rsp + 0x250]"),
    ("old_signer_tail4", 0x3C3EA0E, "660f6e9424b0010000", "movd", "asm", "xmm2, dword ptr [rsp + 0x1b0]"),
    ("old_signer_first16_compare", 0x3C3EA17, "660f748424a0010000", "pcmpeqb", "asm", "xmm0, xmmword ptr [rsp + 0x1a0]"),
    ("unchanged_signer_skip_retirement", 0x3C3EA31, "0f8449fdffff", "je", "target", 0x3C3E780),
    ("change_old_signer_argument", 0x3C3EA37, "488d9424a0010000", "lea", "asm", "rdx, [rsp + 0x1a0]"),
    ("changed_signer_retire", 0x3C3EA49, "e85281ffff", "call", "target", 0x3C36BA0),
    ("retirement_key_save", 0x3C36BB1, "4889542408", "mov", "asm", "qword ptr [rsp + 8], rdx"),
    ("retirement_map", 0x3C37046, "4d8da6e8010000", "lea", "asm", "r12, [r14 + 0x1e8]"),
    ("retirement_key_lookup", 0x3C37055, "e886399200", "call", "target", 0x455A9E0),
    ("retirement_key_reload", 0x3C37148, "488b742408", "mov", "asm", "rsi, qword ptr [rsp + 8]"),
    ("retirement_key_first16", 0x3C37170, "0f1006", "movups", "asm", "xmm0, xmmword ptr [rsi]"),
    ("retirement_map_insert", 0x3C371D9, "e8221d9100", "call", "target", 0x4548F00),
    ("profile_sorted_search", 0x3CDD807, "e8a4748700", "call", "target", 0x4554CB0),
    ("profile_insertion_index", 0x3CDD8F6, "4889d6", "mov", "asm", "rsi, rdx"),
    ("profile_indexed_insert", 0x3CDD8FF, "e89cc58600", "call", "target", 0x4549EA0),
    ("search_comparator_width", 0x4554D83, "ba14000000", "mov", "imm", 20),
    ("search_comparator_import", 0x4554D8E, "ff15bcadf801", "call", "rip", 0x64DFB50),
    ("search_unsigned_lex_order", 0x4554D9C, "4d0f4fec", "cmovg", "asm", "r13, r12"),
    ("search_returns_index", 0x4554E65, "4c89f2", "mov", "asm", "rdx, r14"),
    ("insert_saves_logical_index", 0x4549EB8, "4989f7", "mov", "asm", "r15, rsi"),
    ("insert_row_stride", 0x4549F62, "496bc770", "imul", "imm", 0x70),
    ("retired_field_offset", 0x3D31163, "498d97e8010000", "lea", "asm", "rdx, [r15 + 0x1e8]"),
    ("retired_field_call", 0x3D31172, "e8891a0000", "call", "target", 0x3D32C00),
    ("retired_field_keeps_value", 0x3D32C0B, "4889d3", "mov", "asm", "rbx, rdx"),
    ("retired_field_name", 0x3D32C1E, "488d055374a8fc", "lea", "rip", 0x7BA078),
    ("retired_field_name_length", 0x3D32C25, "ba0f000000", "mov", "imm", 15),
    ("retired_field_name_writer", 0x3D32C36, "e8d5344900", "call", "target", 0x41C6110),
    ("error_display_tag_load", 0x46EF714, "0fb707", "movzx", "asm", "eax, word ptr [rdi]"),
    ("error_display_table", 0x46EF717, "488d0dfe940efc", "lea", "rip", 0x7D8C1C),
    ("ip_error_string", 0x46F03EF, "488d35cbd40efc", "lea", "rip", 0x7DD8C1),
    ("signer_error_string", 0x46F05A2, "488d3533d30efc", "lea", "rip", 0x7DD8DC),
    ("cross_key_error_string", 0x46F0650, "488d35fad20efc", "lea", "rip", 0x7DD951),
]
STRINGS = [
    (0x7BA078, "retired_signers"),
    (0x7DD8C1, "Validator IP already in use"),
    (0x7DD8DC, "Validator signer already in use"),
    (0x7DD951, "Validator signer must not be other validator"),
]
ERROR_ARMS = [(0x133, 0x46F03E4), (0x134, 0x46F0597), (0x137, 0x46F0645)]
MUTATIONS = [
    ("exclude_other_rows_instead_of_self", 0x3C3AB3D, "0f854dffffff", "skip_self_row"),
    ("ignore_owner_tail_four_bytes", 0x3C3AB22, "66410f6e5f00", "candidate_owner_tail4"),
    ("compare_owner_in_place_of_proposed_signer", 0x3C3AB43, "f3410f6f4700", "candidate_signer_first16"),
    ("invert_reverse_alias_guard", 0x3C3ABBB, "0f852b010000", "owner_equals_other_signer"),
    ("route_ip_collision_to_later_signer_error", 0x3C3ABC5, "0f8433010000", "ip_collision"),
    ("ignore_signer_tail_four_bytes", 0x3C3ABE5, "660f6e9424cc000000", "compare_signer_tail4"),
    ("invert_retired_tree_hit", 0x3C3ACBE, "0f85f8000000", "retired_tree_hit"),
    ("invert_retired_ring_hit", 0x3C3AD53, "7567", "retired_ring_hit"),
    ("redirect_unregistration_retirement", 0x3C3E77B, "e82184ffff", "unregister_retire"),
    ("retire_only_unchanged_signer", 0x3C3EA31, "0f8549fdffff", "unchanged_signer_skip_retirement"),
    ("redirect_changed_signer_retirement", 0x3C3EA49, "e85381ffff", "changed_signer_retire"),
    ("redirect_sorted_search", 0x3CDD807, "e8a5748700", "profile_sorted_search"),
    ("discard_sorted_insertion_index", 0x3CDD8F6, "4831f6", "profile_insertion_index"),
    ("redirect_indexed_insert", 0x3CDD8FF, "e89dc58600", "profile_indexed_insert"),
    ("shorten_sorted_key_comparison", 0x4554D83, "ba10000000", "search_comparator_width"),
    ("bind_wrong_retired_state_field", 0x3D31163, "498d97c8010000", "retired_field_offset"),
]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def decode(raw, start):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    result = list(md.disasm(raw, start))
    require(sum(i.size for i in result) == len(raw), f"incomplete decoding at {start:#x}")
    return result


def check_semantics(read):
    """Packet checks independent of file identity and retained-window hashes."""
    rows = []
    for label, va, encoded, mnemonic, mode, expected in ANCHORS:
        raw = read(va, len(bytes.fromhex(encoded)))
        instructions = decode(raw, va)
        require(len(instructions) == 1, f"{label}: expected one instruction")
        ins = instructions[0]
        require(ins.mnemonic == mnemonic, f"{label}: expected {mnemonic}, observed {ins.mnemonic}")
        actual = ins.op_str
        if mode in ("target", "imm"):
            operand = ins.operands[0 if mode == "target" else -1]
            require(operand.type == X86_OP_IMM, f"{label}: expected immediate")
            actual = operand.imm
        elif mode == "rip":
            operand = ins.operands[-1]
            require(operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP,
                    f"{label}: expected RIP-relative operand")
            actual = ins.address + ins.size + operand.mem.disp
        require(actual == expected, f"{label}: expected {expected!r}, observed {actual!r}")
        require(raw.hex() == encoded, f"{label}: instruction bytes differ")
        rows.append(dict(label=label, va=hex(va), bytes=encoded, mnemonic=mnemonic,
                         operands=ins.op_str, checked_operand=hex(actual) if isinstance(actual, int) else actual))
    # These are the actual conditional edges in one row, not global passes
    # giving all 0x137 failures precedence over every other row's 0x133/0x134.
    edges = [(i.address, i.mnemonic, i.operands[0].imm)
             for i in decode(read(0x3C3AB01, 0x109), 0x3C3AB01) if i.group(capstone.CS_GRP_JUMP)]
    require(edges == [(0x3C3AB3D, "je", 0x3C3AA90), (0x3C3AB77, "je", 0x3C3ACEC),
                      (0x3C3ABBB, "je", 0x3C3ACEC), (0x3C3ABC5, "je", 0x3C3ACE8),
                      (0x3C3ABFF, "jne", 0x3C3AA90), (0x3C3AC05, "jmp", 0x3C3ACFE)],
            "per-row control-flow edges differ")
    for va, expected in STRINGS:
        require(read(va, len(expected)) == expected.encode(), f"literal differs at {va:#x}")
    for tag, target in ERROR_ARMS:
        displacement = struct.unpack("<i", read(0x7D8C1C + tag * 4, 4))[0]
        require(0x7D8C1C + displacement == target, f"error display arm differs: {tag:#x}")
    return rows


def controls(read):
    results = []
    for name, va, encoded, expected_failure in MUTATIONS:
        replacement = bytes.fromhex(encoded)

        def mutated_read(start, size):
            raw = bytearray(read(start, size))
            lo, hi = max(start, va), min(start + size, va + len(replacement))
            if lo < hi:
                raw[lo - start:hi - start] = replacement[lo - va:hi - va]
            return bytes(raw)

        try:
            check_semantics(mutated_read)
        except ValueError as error:
            require(str(error).startswith(expected_failure + ":"), f"wrong control failure: {error}")
            require("instruction bytes differ" not in str(error), f"control missed semantic check: {name}")
            results.append(dict(name=name, va=hex(va), mutated_bytes=encoded,
                                rejected_by="decoded_instruction_check", reason=str(error)))
        else:
            raise ValueError(f"corruption accepted: {name}")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="refresh the two derived packet files")
    args = parser.parse_args()
    require(capstone.__version__ == "5.0.7", "reproduce with Capstone 5.0.7")
    data = (ROOT / TARGET).read_bytes()
    require(len(data) == SIZE and hashlib.sha256(data).hexdigest() == SHA256, "target size/SHA-256 mismatch")
    secs = sections(data)

    def section(name):
        found = [s for s in secs if s["name"] == name]
        require(len(found) == 1, f"ambiguous or missing section: {name}")
        return found[0]

    def offset(va, size):
        found = [s for s in secs if s["type"] != 8 and s["address"] <= va
                 and va + size <= s["address"] + s["size"]]
        require(len(found) == 1, f"ambiguous or absent VA mapping: {va:#x}")
        return found[0]["offset"] + va - found[0]["address"]

    def read(va, size):
        at = offset(va, size)
        return data[at:at + size]

    text = section(".text")
    require(text["flags"] & 4, ".text is not executable")
    _, all_fdes = eh_frame_records(data, secs)
    fdes = []
    for name, start, end in EXTENTS:
        found = [f for f in all_fdes if f["start"] == start]
        require(len(found) == 1 and found[0]["end"] == end, f"FDE differs: {name}")
        fdes.append(dict(inferred_name=name, **{k: hex(v) if v is not None else None
                                              for k, v in found[0].items()}))
    # Establish instruction boundaries from each enclosing FDE's start, so
    # an interior byte cannot impersonate a selected instruction or window.
    starts, ends = set(), set()
    for _, start, end in EXTENTS:
        for ins in decode(read(start, end - start), start):
            starts.add(ins.address)
            ends.add(ins.address + ins.size)
    for label, va, encoded, *_ in ANCHORS:
        require(va in starts and va + len(bytes.fromhex(encoded)) in ends,
                f"anchor is not FDE-aligned: {label}")
    for name, start, end in WINDOWS:
        require(start in starts and end in ends, f"window is not FDE-aligned: {name}")
    rela = section(".rela.dyn")
    records = list(struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]))
    relocations = []
    for slot, target in [(0x64E5BE8, 0x46F3FC0), (0x64E9650, 0x469B540), (0x64E7F00, 0x3C377B0)]:
        require([r for r in records if r[0] == slot] == [(slot, 8, target)], f"relative slot differs: {slot:#x}")
        relocations.append(dict(slot=hex(slot), type="R_X86_64_RELATIVE", addend=hex(target)))
    imported = [r for r in records if r[0] == 0x64DFB50]
    require(len(imported) == 1 and imported[0][1] & 0xFFFFFFFF == 6 and imported[0][2] == 0,
            "memcmp GLOB_DAT relocation differs")
    dynsym, dynstr = section(".dynsym"), section(".dynstr")
    symbol = imported[0][1] >> 32
    name_offset = struct.unpack_from("<I", data, dynsym["offset"] + symbol * 24)[0]
    start = dynstr["offset"] + name_offset
    end = data.index(b"\0", start, dynstr["offset"] + dynstr["size"])
    require(data[start:end] == b"memcmp", "key comparator import differs")
    relocations.append(dict(slot="0x64dfb50", type="R_X86_64_GLOB_DAT", symbol="memcmp", symbol_index=symbol))
    anchors = check_semantics(read)
    negative_controls = controls(read)
    windows, lines = [], [f"node #115 SHA-256 {SHA256}", "ELF virtual addresses; Capstone 5.0.7 x86-64 Intel syntax.", "Static observations; names, contracts and CFG interpretation are manually assigned."]
    previous_end = 0
    for _, start, end in sorted(WINDOWS, key=lambda w: w[1]):
        require(start >= previous_end, "selected windows overlap")
        previous_end = end
    for name, start, end in WINDOWS:
        owners = [n for n, lo, hi in EXTENTS if lo <= start < end <= hi]
        require(len(owners) == 1, f"window outside one selected FDE: {name}")
        require(text["address"] <= start < end <= text["address"] + text["size"], "window outside .text")
        raw, insns = read(start, end - start), decode(read(start, end - start), start)
        windows.append(dict(name=name, start=hex(start), end=hex(end), file_offset=hex(offset(start, len(raw))),
                            size=len(raw), sha256=hashlib.sha256(raw).hexdigest(), instructions=len(insns),
                            containing_fde_name=owners[0]))
        lines += ["", f"[{name}] {start:#x}..{end:#x}; file offset {offset(start, len(raw)):#x}"]
        lines += [f"{i.address:#x}: {i.bytes.hex():30} {i.mnemonic} {i.op_str}".rstrip() for i in insns]
    report = dict(target=dict(path=TARGET, release=115, size=SIZE, sha256=SHA256),
                  tool=dict(capstone=capstone.__version__, mode="x86-64", syntax="Intel", static_only=True),
                  coordinate_system="ELF virtual addresses; intervals are half-open",
                  fde_extents=fdes, relocations=relocations, instruction_anchors=anchors, windows=windows,
                  selected_window_denominator=dict(nonoverlapping_windows=len(windows),
                      native_bytes=sum(w["size"] for w in windows), instructions=sum(w["instructions"] for w in windows),
                      meaning="Retained observation bytes only; not compared/reconstructed implementation coverage."),
                  data_literals=[dict(va=hex(va), length=len(s), bytes=s.encode().hex(), text=s) for va, s in STRINGS],
                  error_display_arms=[dict(tag=hex(t), slot=hex(0x7D8C1C + t * 4),
                      bytes=read(0x7D8C1C + t * 4, 4).hex(), target=hex(a)) for t, a in ERROR_ARMS],
                  negative_controls=negative_controls,
                  manual_interpretation=[
                      "After primitive validation, skip the candidate's own validator row. For each other row: candidate signer equals row owner OR candidate owner equals row signer gives 0x137; equal IP gives 0x133; equal signer gives 0x134. First failing row wins.",
                      "Private-IP exemption affects the primitive global-IP check; no separate exemption branch skips the subsequent conflict scan.",
                      "After all rows pass, candidate signer membership in state+0x1e8 gives 0x134. The serializer names this collection retired_signers.",
                      "Both unregister and successful signer-changing profile updates call the retirement helper with the old signer. Equality of all 20 signer bytes skips that call, so IP-only changes do not retire a signer.",
                      "Ascending full-20-byte validator order is a valid hybrid-map premise supported by forward iteration, memcmp-based binary search and indexed insertion; see order-provenance.md."],
                  related_evidence=["../profile-precedence/", "../../RE-010-node115-validator-unregister-source/",
                                    "../../RE-009-quantities-map-entry-115/", "order-provenance.md"],
                  limitations=[
                      "Selected instruction checks and mutation rejection are not a full symbolic CFG proof or native runtime comparison.",
                      "Retired-signers membership is a key-only projection. History payloads, expiry/removal and shared jailing/epoch integration are not reconstructed here; reservation is not claimed to be permanent.",
                      "Successful ChangeProfile examples presume passage of the existing unmodeled protection guard at 0x3c3e959 (failure tag 0x155) before cooldowns and insertion.",
                      "Sorted valid map state is a premise. Promotion/sort/bulk-construction closure and malformed native storage are not established.",
                      "FDEs are unwind-described ranges, not complete logical functions or ownership proof. No component gate, byte-equivalence or full lifecycle claim is made."])
    for name, content in {"evidence.json": json.dumps(report, indent=2) + "\n",
                          "native-disassembly.txt": "\n".join(lines) + "\n"}.items():
        if args.write:
            (PACKET / name).write_text(content)
        else:
            require((PACKET / name).read_text() == content, f"retained {name} differs")
    print(json.dumps(dict(result="ok", target_sha256=SHA256, capstone=capstone.__version__,
                          fde_extents=len(fdes), instruction_anchors=len(anchors),
                          selected_window_denominator=report["selected_window_denominator"],
                          negative_controls=negative_controls, target_executed=False), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        print(f"profile-conflicts: {error}", file=sys.stderr)
        raise SystemExit(1)
