#!/usr/bin/env python3
"""Replay-only verification for the unmatched node #115 DEX entry-spill probe."""
from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_PATH = ROOT / "artifacts" / "node" / "115" / "hl-node"
START, END = 0x4527670, 0x4527821
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_BODY_SHA256 = "f43a04d263a5aaba601f3ab680d3cb940bd3fd9297b30c2596c47e0500178e3f"
CANDIDATE_BODY_SHA256 = "1efb46ec3241fcdcf882dd9a48621c322605347d2ff1706b73a60c5aab269c54"
SEQUENCE_SHA256 = "d8e683f618b4d416db4cddbb628abad4b04e49f554023cfe492c88588a40bced"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

sys.path.insert(0, str(ROOT / "research" / "work-items" / "RE-007-node115-dex-registry-vote-event"))
from rebuild import load_fde_map  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def target_body(data: bytes) -> bytes:
    require(sha(data) == TARGET_SHA256, "target SHA-256")
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    delta = text["sh_addr"] - text["sh_offset"]
    body = data[START - delta:END - delta]
    require(len(body) == END - START == 433, "target extent")
    require(sha(body) == TARGET_BODY_SHA256, "target body SHA-256")
    return body


def decode(body: bytes, base: int) -> list:
    instructions = list(MD.disasm(body, base))
    require(sum(ins.size for ins in instructions) == len(body), "partial disassembly")
    return instructions


def disassembly(body: bytes, base: int) -> str:
    return "\n".join(
        f"{ins.address:016x}  {ins.bytes.hex():<24} {ins.mnemonic:<8} {ins.op_str}".rstrip()
        for ins in decode(body, base)
    ) + "\n"


def instruction_entries(target: list, candidate: list) -> list[dict]:
    entries = []
    for index, (t, c) in enumerate(zip(target, candidate)):
        entries.append({
            "index": index,
            "target_address": t.address,
            "target_offset": t.address - START,
            "candidate_offset": c.address,
            "target_bytes": t.bytes.hex(),
            "candidate_bytes": c.bytes.hex(),
            "target_mnemonic": t.mnemonic,
            "candidate_mnemonic": c.mnemonic,
            "target_operands": t.op_str,
            "candidate_operands": c.op_str,
        })
    return entries


def extract_candidate(object_data: bytes) -> tuple[bytes, list[dict], str]:
    elf = ELFFile(io.BytesIO(object_data))
    found = []
    for symbol in elf.get_section_by_name(".symtab").iter_symbols():
        if "dex_class5check17h" not in symbol.name or symbol["st_info"]["type"] != "STT_FUNC":
            continue
        section = elf.get_section(symbol["st_shndx"])
        require(symbol["st_value"] == 0 and symbol["st_size"] == section.data_size, "candidate symbol extent")
        relocations = []
        for relsec in elf.iter_sections():
            if relsec["sh_type"] != "SHT_RELA" or relsec["sh_info"] != symbol["st_shndx"]:
                continue
            for rel in relsec.iter_relocations():
                relocations.append({
                    "offset": rel["r_offset"], "width": 4,
                    "type": rel["r_info_type"], "addend": rel["r_addend"],
                })
        found.append((section.data(), relocations, symbol.name))
    require(len(found) == 1, "candidate symbol count")
    return found[0]


def manifest_rows() -> list[list[str]]:
    rows = []
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['Cargo.lock', 'Cargo.toml', 'README.md', 'baseline.rs', 'candidate.bin', 'candidate.disasm', 'candidate.objdump', 'candidate.rcgu.o', 'instructions.json', 'l1/src/dex_registry/clearinghouses.rs', 'main.rs', 'mnemonics.txt', 'records.json', 'replay.log', 'support/Cargo.toml', 'support/src/lib.rs', 'target.bin', 'target.disasm', 'target.objdump', 'variants.json', 'variants/aligned-flag-original.bin', 'variants/aligned-flag-original.disasm', 'variants/aligned-flag-original.objdump', 'variants/aligned-flag.bin', 'variants/aligned-flag.disasm', 'variants/aligned-flag.objdump', 'variants/cell-u32.bin', 'variants/cell-u32.disasm', 'variants/cell-u32.objdump', 'variants/cpu-native.bin', 'variants/cpu-native.disasm', 'variants/cpu-native.objdump', 'variants/cpu-v2.bin', 'variants/cpu-v2.disasm', 'variants/cpu-v2.objdump', 'variants/cpu-v3.bin', 'variants/cpu-v3.disasm', 'variants/cpu-v3.objdump', 'variants/cpu-v4.bin', 'variants/cpu-v4.disasm', 'variants/cpu-v4.objdump', 'variants/generic-hold-1.bin', 'variants/generic-hold-1.disasm', 'variants/generic-hold-1.objdump', 'variants/generic-hold-2.bin', 'variants/generic-hold-2.disasm', 'variants/generic-hold-2.objdump', 'variants/maybeuninit-u32.bin', 'variants/maybeuninit-u32.disasm', 'variants/maybeuninit-u32.objdump', 'variants/param-i32.bin', 'variants/param-i32.disasm', 'variants/param-i32.objdump', 'variants/param-u32.bin', 'variants/param-u32.disasm', 'variants/param-u32.objdump', 'variants/param-u8.bin', 'variants/param-u8.disasm', 'variants/param-u8.objdump', 'variants/r8-comment.bin', 'variants/r8-comment.disasm', 'variants/r8-comment.objdump', 'variants/r8-in-lateout.bin', 'variants/r8-in-lateout.disasm', 'variants/r8-in-lateout.objdump', 'variants/r8-lateout.bin', 'variants/r8-lateout.disasm', 'variants/r8-lateout.objdump', 'variants/r8.bin', 'variants/r8.disasm', 'variants/r8.objdump', 'variants/rawbool-reversed.bin', 'variants/rawbool-reversed.disasm', 'variants/rawbool-reversed.objdump', 'variants/ref-u32.bin', 'variants/ref-u32.disasm', 'variants/ref-u32.objdump', 'variants/src/aligned-flag-original.rs', 'variants/src/aligned-flag.rs', 'variants/src/cell-u32.rs', 'variants/src/generic-hold-1.rs', 'variants/src/generic-hold-2.rs', 'variants/src/maybeuninit-u32.rs', 'variants/src/param-i32.rs', 'variants/src/param-u32.rs', 'variants/src/param-u8.rs', 'variants/src/r8-in-lateout.rs', 'variants/src/r8-lateout.rs', 'variants/src/rawbool-reversed.rs', 'variants/src/ref-u32.rs', 'variants/src/u8-reversed-blackbox-kind.rs', 'variants/src/u8-reversed-r14-both-specific.rs', 'variants/src/u8-reversed-r14-errors.rs', 'variants/src/u8-reversed-r14-hold.rs', 'variants/src/u8-reversed-r14-rejected-generic.rs', 'variants/src/u8-reversed-r14-rejected-specific.rs', 'variants/src/u8-reversed-r14-required-generic.rs', 'variants/src/u8-reversed-r14-required-specific.rs', 'variants/src/u8-reversed-rbp-kind.rs', 'variants/src/u8-reversed.rs', 'variants/src/union-normal.rs', 'variants/src/union.rs', 'variants/src/unsafecell-u32.rs', 'variants/u32.bin', 'variants/u32.disasm', 'variants/u32.objdump', 'variants/u8-reversed-blackbox-kind.bin', 'variants/u8-reversed-blackbox-kind.disasm', 'variants/u8-reversed-blackbox-kind.objdump', 'variants/u8-reversed-r14-both-specific.bin', 'variants/u8-reversed-r14-both-specific.disasm', 'variants/u8-reversed-r14-both-specific.objdump', 'variants/u8-reversed-r14-errors.bin', 'variants/u8-reversed-r14-errors.disasm', 'variants/u8-reversed-r14-errors.objdump', 'variants/u8-reversed-r14-hold.bin', 'variants/u8-reversed-r14-hold.disasm', 'variants/u8-reversed-r14-hold.objdump', 'variants/u8-reversed-r14-rejected-generic.bin', 'variants/u8-reversed-r14-rejected-generic.disasm', 'variants/u8-reversed-r14-rejected-generic.objdump', 'variants/u8-reversed-r14-rejected-specific.bin', 'variants/u8-reversed-r14-rejected-specific.disasm', 'variants/u8-reversed-r14-rejected-specific.objdump', 'variants/u8-reversed-r14-required-generic.bin', 'variants/u8-reversed-r14-required-generic.disasm', 'variants/u8-reversed-r14-required-generic.objdump', 'variants/u8-reversed-r14-required-specific.bin', 'variants/u8-reversed-r14-required-specific.disasm', 'variants/u8-reversed-r14-required-specific.objdump', 'variants/u8-reversed.bin', 'variants/u8-reversed.disasm', 'variants/u8-reversed.objdump', 'variants/union-normal.bin', 'variants/union-normal.disasm', 'variants/union-normal.objdump', 'variants/union.bin', 'variants/union.disasm', 'variants/union.objdump', 'variants/unsafecell-u32.bin', 'variants/unsafecell-u32.disasm', 'variants/unsafecell-u32.objdump', 'variants/volatile-write-bool.bin', 'variants/volatile-write-bool.disasm', 'variants/volatile-write-bool.objdump', 'variants/volatile-write-rawbool.bin', 'variants/volatile-write-rawbool.disasm', 'variants/volatile-write-rawbool.objdump', 'variants/volatile-write-u8.bin', 'variants/volatile-write-u8.disasm', 'variants/volatile-write-u8.objdump', 'variants/volatile-write.bin', 'variants/volatile-write.disasm', 'variants/volatile-write.objdump', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        if line:
            digest, relative = line.split("  ", 1)
            rows.append([digest, relative])
    require(rows, "empty manifest")
    return rows


def load_bundle() -> dict:
    target = bytearray(target_body(TARGET_PATH.read_bytes()))
    variants = json.loads((HERE / "variants.json").read_text())
    return {
        "doc": json.loads((HERE / "records.json").read_text()),
        "target": target,
        "target_file": bytearray((HERE / "target.bin").read_bytes()),
        "candidate": bytearray((HERE / "candidate.bin").read_bytes()),
        "candidate_object": bytearray((HERE / "candidate.rcgu.o").read_bytes()),
        "fdes": load_fde_map(),
        "instructions": json.loads((HERE / "instructions.json").read_text()),
        "mnemonics": (HERE / "mnemonics.txt").read_text(),
        "target_disasm": (HERE / "target.disasm").read_text(),
        "candidate_disasm": (HERE / "candidate.disasm").read_text(),
        "target_objdump": (HERE / "target.objdump").read_text(),
        "candidate_objdump": (HERE / "candidate.objdump").read_text(),
        "variants": variants,
        "variant_bodies": {row["name"]: bytearray((HERE / row["body"]).read_bytes()) for row in variants["candidates"]},
        "manifest": manifest_rows(),
    }


def verify_manifest(rows: list[list[str]]) -> None:
    seen = set()
    for digest, relative in rows:
        require(relative not in seen, "duplicate manifest row")
        seen.add(relative)
        path = HERE / relative
        require(path.is_file() and path.resolve().is_relative_to(HERE), f"manifest path {relative}")
        require(sha(path.read_bytes()) == digest, f"manifest digest {relative}")


def verify_bundle(bundle: dict) -> None:
    doc = bundle["doc"]
    target = bundle["target"]
    candidate = bundle["candidate"]
    require(target == bundle["target_file"], "committed target body drift")
    require(len(target) == 433 and sha(target) == TARGET_BODY_SHA256, "target body identity")
    require(len(candidate) == 423 and sha(candidate) == CANDIDATE_BODY_SHA256, "candidate body identity")
    require(bundle["fdes"].get(START) == END, "target FDE boundary")
    require(doc["base_commit"] == "76c195109a95d6b5c495f607bd0d847f703f087b", "base commit")
    require(doc["predecessor"]["pr"] == 11501, "predecessor PR")
    require(doc["predecessor"]["commit"] == "7d60f90011680c1950ca3147ce0e9247a470afe4", "predecessor commit")
    require(doc["target"]["sha256"] == TARGET_SHA256, "record target identity")
    require(doc["target"]["body_sha256"] == sha(target) and doc["target"]["bytes"] == 433, "record target body")
    require(doc["candidate"]["body_sha256"] == sha(candidate) and doc["candidate"]["bytes"] == 423, "record candidate body")
    require(sha(bundle["candidate_object"]) == doc["candidate"]["object_sha256"], "candidate object identity")
    object_body, relocations, symbol = extract_candidate(bundle["candidate_object"])
    require(object_body == candidate, "object/body replay mismatch")
    require(relocations == doc["candidate"]["relocations"], "candidate relocations")
    require(symbol == doc["candidate"]["compiled_symbol"], "candidate symbol")

    comparison = doc["comparison"]
    require(comparison["comparison_mode"] == "extent-mismatch-register-allocation", "comparison mode")
    for field in ("relocation_qualified", "registered_window", "identity_credit", "gate_credit", "progress_credit"):
        require(comparison[field] is False, f"false credit required: {field}")
    require(comparison["raw_equal_bytes"] is None, "raw-equal credit on unequal extents")
    require(comparison["normalized_equal_bytes"] is None, "normalized credit on unequal extents")
    require(comparison["extent_delta"] == -10, "extent delta")

    target_ins = decode(target, START)
    candidate_ins = decode(candidate, 0)
    require(len(target_ins) == len(candidate_ins) == 103, "instruction count")
    require(comparison["instruction_count"] == comparison["candidate_instruction_count"] == 103, "record instruction count")
    mnemonics = [ins.mnemonic for ins in target_ins]
    require(mnemonics == [ins.mnemonic for ins in candidate_ins], "mnemonic sequence mismatch")
    mnemonic_text = "\n".join(mnemonics) + "\n"
    require(bundle["mnemonics"] == mnemonic_text, "committed mnemonic sequence drift")
    require(sha(mnemonic_text.encode()) == SEQUENCE_SHA256, "mnemonic sequence digest")
    require(comparison["mnemonic_sequence_equal"] is True, "mnemonic equality record")
    require(comparison["mnemonic_sequence_sha256"] == SEQUENCE_SHA256, "record mnemonic digest")
    expected_entries = instruction_entries(target_ins, candidate_ins)
    require(bundle["instructions"]["count"] == 103, "instruction record count")
    require(bundle["instructions"]["mnemonic_sequence_equal"] is True, "instruction record equality")
    require(bundle["instructions"]["mnemonic_sequence_sha256"] == SEQUENCE_SHA256, "instruction record digest")
    require(bundle["instructions"]["entries"] == expected_entries, "paired instruction replay")

    entry = comparison["entry_store"]
    require(entry == {"target_offset": 17, "candidate_offset": 17, "bytes": "4489442404", "instruction": "mov DWORD PTR [rsp+0x4],r8d"}, "entry record")
    require(target_ins[7].bytes.hex() == candidate_ins[7].bytes.hex() == "4489442404", "entry store bytes")
    require(target_ins[7].op_str == candidate_ins[7].op_str == "dword ptr [rsp + 4], r8d", "entry store instruction")
    late_index = next(i for i, ins in enumerate(target_ins) if ins.mnemonic == "cmp" and ins.op_str == "al, 2")
    late = comparison["late_branch"]
    expected_late_mnemonics = ["cmp", "je", "cmp", "jne", "mov", "test", "jne"]
    require(late["target_start_offset"] == 0x13B and late["candidate_start_offset"] == 0x132, "late offsets")
    require(late["mnemonics"] == expected_late_mnemonics, "late mnemonic record")
    require([ins.mnemonic for ins in target_ins[late_index:late_index + 7]] == expected_late_mnemonics, "target late sequence")
    require([ins.mnemonic for ins in candidate_ins[late_index:late_index + 7]] == expected_late_mnemonics, "candidate late sequence")
    require(target_ins[late_index + 2].op_str == candidate_ins[late_index + 2].op_str == "byte ptr [rsp + 4], 0", "late byte comparison")
    require(target_ins[late_index + 3].mnemonic == candidate_ins[late_index + 3].mnemonic == "jne", "late branch")
    require(target_ins[late_index + 4].op_str == "r14w, 0x120", "target late tag register")
    require(candidate_ins[late_index + 4].op_str == "bp, 0x120", "candidate late tag register")
    require(late["target_error_tag_register"] == "r14w" and late["candidate_error_tag_register"] == "bp", "late tag record")
    target_approvals = next(ins for ins in target_ins if ins.address - START == 0x5B)
    candidate_approvals = next(ins for ins in candidate_ins if ins.address == 0x5B)
    require(target_approvals.op_str == "rbp, qword ptr [r13 + 0x408]", "target approvals tag/niche allocation")
    require(candidate_approvals.op_str == "r14, qword ptr [r13 + 0x408]", "candidate approvals tag/niche allocation")

    require(bundle["target_disasm"] == disassembly(target, START), "target disassembly drift")
    require(bundle["candidate_disasm"] == disassembly(candidate, 0), "candidate disassembly drift")
    for raw in (bundle["target_objdump"], bundle["candidate_objdump"]):
        require("mov    DWORD PTR [rsp+0x4],r8d" in raw, "raw objdump entry store")
        require("cmp    BYTE PTR [rsp+0x4],0x0" in raw, "raw objdump late comparison")
    require("mov    r14w,0x120" in bundle["target_objdump"], "raw target tag allocation")
    require("mov    bp,0x120" in bundle["candidate_objdump"], "raw candidate tag allocation")

    variants = bundle["variants"]
    require(variants["candidate_count"] == len(variants["candidates"]) == 36, "variant count")
    require(doc["negative_variants"]["candidate_count"] == 36, "record variant count")
    require(doc["negative_variants"]["compile_rejected_count"] == len(variants["compile_rejected"]) == 1, "compile-rejected count")
    require(doc["negative_variants"]["new_codegen_probes_for_packaging"] == 0, "packaging compiled a probe")
    for row in variants["candidates"]:
        body = bundle["variant_bodies"][row["name"]]
        require(len(body) == row["bytes"] and sha(body) == row["sha256"], f"variant identity {row['name']}")
        require(body != target and row["target_equal"] is False, f"variant promoted {row['name']}")
        require((HERE / row["disassembly"]).read_text() == disassembly(body, 0), f"variant disassembly {row['name']}")
        require((HERE / row["raw_objdump"]).is_file(), f"variant raw objdump {row['name']}")
        if row["source"] is not None:
            require((HERE / row["source"]).is_file(), f"variant source {row['name']}")
    rejected = variants["compile_rejected"][0]
    require(rejected["name"] == "u8-reversed-rbp-kind", "compile-rejected name")
    require("frame pointer cannot be used" in rejected["error"], "compile-rejected reason")
    require((HERE / rejected["source"]).is_file(), "compile-rejected source")
    verify_manifest(bundle["manifest"])


def self_test() -> int:
    baseline = load_bundle()
    rejected = 0

    def expect_rejection(mutator) -> None:
        nonlocal rejected
        altered = copy.deepcopy(baseline)
        mutator(altered)
        try:
            verify_bundle(altered)
        except (ValueError, KeyError, IndexError):
            rejected += 1
        else:
            raise ValueError("corruption control accepted")

    expect_rejection(lambda b: b["target"].__setitem__(0, b["target"][0] ^ 1))
    expect_rejection(lambda b: b["candidate"].__setitem__(0, b["candidate"][0] ^ 1))
    expect_rejection(lambda b: b["candidate"].__setitem__(0x11, b["candidate"][0x11] ^ 1))
    expect_rejection(lambda b: b["candidate"].__setitem__(0x13A, b["candidate"][0x13A] ^ 1))
    expect_rejection(lambda b: b["target_file"].__setitem__(0, b["target_file"][0] ^ 1))
    expect_rejection(lambda b: b["doc"]["target"].__setitem__("sha256", "0" * 64))
    expect_rejection(lambda b: b["doc"]["candidate"].__setitem__("body_sha256", "0" * 64))
    expect_rejection(lambda b: b["doc"]["candidate"].__setitem__("bytes", 433))
    expect_rejection(lambda b: b["doc"]["target"].__setitem__("bytes", 423))
    for field in ("relocation_qualified", "registered_window", "identity_credit", "gate_credit", "progress_credit"):
        expect_rejection(lambda b, field=field: b["doc"]["comparison"].__setitem__(field, True))
    expect_rejection(lambda b: b["doc"]["comparison"].__setitem__("raw_equal_bytes", 0))
    expect_rejection(lambda b: b["doc"]["comparison"].__setitem__("normalized_equal_bytes", 0))
    expect_rejection(lambda b: b["doc"]["comparison"].__setitem__("instruction_count", 102))
    expect_rejection(lambda b: b["doc"]["comparison"].__setitem__("mnemonic_sequence_sha256", "0" * 64))
    expect_rejection(lambda b: b["instructions"]["entries"][0].__setitem__("target_mnemonic", "nop"))
    expect_rejection(lambda b: b["instructions"]["entries"][7].__setitem__("target_bytes", "00" * 5))
    expect_rejection(lambda b: b["doc"]["comparison"]["late_branch"].__setitem__("target_start_offset", 0))
    expect_rejection(lambda b: b["fdes"].__setitem__(START, END + 1))
    first_name = baseline["variants"]["candidates"][0]["name"]
    expect_rejection(lambda b: b["variant_bodies"][first_name].__setitem__(0, b["variant_bodies"][first_name][0] ^ 1))
    expect_rejection(lambda b: b["variants"]["candidates"][0].__setitem__("sha256", "0" * 64))
    expect_rejection(lambda b: b["variants"].__setitem__("candidate_count", 35))
    expect_rejection(lambda b: b["candidate_object"].__setitem__(-1, b["candidate_object"][-1] ^ 1))
    expect_rejection(lambda b: b.__setitem__("target_disasm", b["target_disasm"].replace("push", "nop", 1)))
    expect_rejection(lambda b: b.__setitem__("candidate_disasm", b["candidate_disasm"].replace("push", "nop", 1)))
    expect_rejection(lambda b: b["manifest"][0].__setitem__(0, "0" * 64))
    expect_rejection(lambda b: b.__setitem__("target_objdump", b["target_objdump"].replace("mov    DWORD PTR [rsp+0x4],r8d", "removed", 1)))
    expect_rejection(lambda b: b.__setitem__("candidate_objdump", b["candidate_objdump"].replace("cmp    BYTE PTR [rsp+0x4],0x0", "removed", 1)))
    expect_rejection(lambda b: b["doc"]["negative_variants"].__setitem__("candidate_count", 35))
    require(rejected == 32, f"negative-control count {rejected}")
    return rejected


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify-only", action="store_true", help="accepted for packet convention; replay is always read-only")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    verify_bundle(load_bundle())
    controls = self_test() if args.self_test else 0
    print(
        f"PASS unmatched entry-spill evidence: target=433 B {TARGET_BODY_SHA256}; "
        f"candidate=423 B {CANDIDATE_BODY_SHA256}; instructions=103/103 mnemonic-equal; "
        f"variants=36+1 compile-rejected; qualified=false; negative_controls={controls}/32; "
        "no raw-equal, window, identity, gate, or progress credit"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
