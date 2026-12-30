#!/usr/bin/env python3
"""Reproduce and verify the unmatched #115 DEX approval caller rebuild."""
from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_PATH = ROOT / "artifacts" / "node" / "115" / "hl-node"
START, END = 0x4527670, 0x4527821
EXPECTED_TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_TARGET_BODY_SHA256 = "f43a04d263a5aaba601f3ab680d3cb940bd3fd9297b30c2596c47e0500178e3f"
EXPECTED_CANDIDATE_LEN = 435
EXPECTED_CANDIDATE_SHA256 = "e8848331348fca16aa6136fd75fc5bab503c3256bac43f90fb822b9ac5a9d762"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

sys.path.insert(0, str(ROOT / "research" / "work-items" / "RE-007-node115-dex-registry-vote-event"))
sys.path.insert(0, str(ROOT / "research" / "work-items" / "RE-007-i3920-dex-registry-approval"))
from rebuild import load_fde_map  # noqa: E402
from verify import decode as decode_target  # noqa: E402


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def target_body(data: bytes) -> bytes:
    require(sha(data) == EXPECTED_TARGET_SHA256, "target SHA-256")
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    delta = text["sh_addr"] - text["sh_offset"]
    body = data[START - delta:END - delta]
    require(len(body) == END - START == 433, "target extent")
    require(sha(body) == EXPECTED_TARGET_BODY_SHA256, "target body SHA-256")
    return body


def disassembly(body: bytes) -> str:
    lines = []
    for ins in MD.disasm(body, START):
        lines.append(f"{ins.address:016x}  {ins.bytes.hex():<24} {ins.mnemonic:<8} {ins.op_str}".rstrip())
    require(len(lines) > 50, "partial disassembly")
    return "\n".join(lines) + "\n"


def extract_candidate(object_path: Path) -> tuple[bytes, list[dict], str] | None:
    elf = ELFFile(io.BytesIO(object_path.read_bytes()))
    symtab = elf.get_section_by_name(".symtab")
    found = []
    for symbol in symtab.iter_symbols():
        if "dex_class5check17h" not in symbol.name or symbol["st_info"]["type"] != "STT_FUNC":
            continue
        section = elf.get_section(symbol["st_shndx"])
        require(symbol["st_value"] == 0 and symbol["st_size"] == section.data_size, "candidate symbol extent")
        relocations = []
        for relsec in elf.iter_sections():
            if relsec["sh_type"] != "SHT_RELA" or relsec["sh_info"] != symbol["st_shndx"]:
                continue
            for rel in relsec.iter_relocations():
                offset = rel["r_offset"] - symbol["st_value"]
                if 0 <= offset < symbol["st_size"]:
                    relocations.append({
                        "offset": offset,
                        "width": 4,
                        "type": rel["r_info_type"],
                        "addend": rel["r_addend"],
                    })
        found.append((section.data(), relocations, symbol.name))
    require(len(found) <= 1, f"candidate symbol count {len(found)}")
    return found[0] if found else None


def compile_candidate() -> tuple[bytes, list[dict], str, str]:
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp)
        command = [
            "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--quiet",
            "--", "-Csave-temps",
        ]
        subprocess.run(command, cwd=HERE, env=env, check=True)
        candidates = list((Path(tmp) / "release" / "deps").glob("dex_class-*.rcgu.o"))
        found = []
        for path in candidates:
            extracted = extract_candidate(path)
            if extracted is not None:
                found.append(extracted)
        require(len(found) == 1, f"compiled candidate count {len(found)}")
        body, relocations, symbol = found[0]
        return body, relocations, symbol, version


def make_records(candidate: bytes, relocations: list[dict], symbol: str, compiler: str, target: bytes) -> dict:
    return {
        "work_item": HERE.name,
        "issue": 3920,
        "component": "dex-registry",
        "base_commit": "456c5f3bac1670c34efd6600ee188bd54af4032d",
        "target": {
            "path": "artifacts/node/115/hl-node",
            "sha256": EXPECTED_TARGET_SHA256,
            "coordinate_system": "ELF virtual address",
            "fde_start": START,
            "fde_end": END,
            "body_sha256": sha(target),
            "bytes": len(target),
        },
        "candidate": {
            "path": "candidate.bin",
            "body_sha256": sha(candidate),
            "bytes": len(candidate),
            "compiled_symbol": symbol,
            "compiler": compiler,
            "build": "cargo +1.95.0 rustc --release --offline --locked -- -Csave-temps",
            "relocations": relocations,
        },
        "comparison": {
            "comparison_mode": "extent-mismatch",
            "relocation_qualified": False,
            "raw_equal_bytes": None,
            "registered_window": False,
            "identity_credit": False,
            "extent_delta": len(candidate) - len(target),
            "remaining_difference": (
                "Target stores r8d at [rsp+4] on entry (5 B). Candidate moves r8d to ebp at +0x1b "
                "(3 B), then stores ebp at [rsp+4] at +0x4c (4 B). Subsequent instructions retain "
                "the same order with a +2 B candidate offset; branch displacements and relocation "
                "operands differ accordingly."
            ),
        },
        "observed_helpers": {
            "0x44e0810": "error cleanup/drop; exact source identity not claimed",
            "0x35bea90": "tree search returning Result<Found, ()> by sret; algorithm not reconstructed",
            "0x455ada0": "sorted VecDeque binary search; stand-in callee only",
        },
        "codegen_devices": [
            "The noinline tree_search stand-in returns a synthetic Found value and is not executable semantics.",
            "A raw non-volatile read preserves the target's final approval-tag reread.",
            "Found.padding preserves the target payload offset +0x18 for index; its source meaning is unknown.",
        ],
        "limitations": [
            "The 433-byte target body is not reproduced: the candidate is 435 bytes.",
            "No tree-search, error-cleanup, or ring-search helper body is compared or claimed.",
            "The synthetic helper makes this packet build-only; no behavior fixtures are run for this candidate.",
            "No gate, progress counter, catalogue, or byte-window registry is changed.",
        ],
    }


def verify_records(doc: dict, candidate: bytes, target: bytes, fdes: dict[int, int]) -> None:
    require(fdes.get(START) == END, "target FDE boundary")
    require(doc["target"]["sha256"] == EXPECTED_TARGET_SHA256, "record target identity")
    require(doc["target"]["body_sha256"] == sha(target), "record target body")
    require(doc["target"]["bytes"] == len(target) == 433, "record target length")
    require(doc["candidate"]["body_sha256"] == sha(candidate), "record candidate body")
    require(doc["candidate"]["bytes"] == len(candidate) == EXPECTED_CANDIDATE_LEN, "candidate length")
    require(sha(candidate) == EXPECTED_CANDIDATE_SHA256, "candidate digest")
    comparison = doc["comparison"]
    require(comparison["comparison_mode"] == "extent-mismatch", "comparison mode")
    require(comparison["relocation_qualified"] is False, "near miss promoted to qualified")
    require(comparison["registered_window"] is False and comparison["identity_credit"] is False, "credit claim")
    require(comparison["raw_equal_bytes"] is None, "raw metric on unequal extents")
    require(comparison["extent_delta"] == len(candidate) - len(target) == 2, "extent delta")
    decode_target(target)


def self_test(doc: dict, candidate: bytes, target: bytes, fdes: dict[int, int]) -> int:
    rejected = 0
    bad = bytearray(candidate)
    bad[0] ^= 1
    try:
        verify_records(doc, bytes(bad), target, fdes)
    except ValueError:
        rejected += 1
    else:
        raise ValueError("candidate corruption accepted")

    for path, value in (("body_sha256", "0" * 64), ("bytes", 433)):
        altered = copy.deepcopy(doc)
        altered["candidate"][path] = value
        try:
            verify_records(altered, candidate, target, fdes)
        except ValueError:
            rejected += 1
        else:
            raise ValueError(f"record corruption accepted: {path}")

    altered = copy.deepcopy(doc)
    altered["comparison"]["relocation_qualified"] = True
    try:
        verify_records(altered, candidate, target, fdes)
    except ValueError:
        rejected += 1
    else:
        raise ValueError("false qualification accepted")

    altered_fdes = dict(fdes)
    altered_fdes[START] = END + 1
    try:
        verify_records(doc, candidate, target, altered_fdes)
    except ValueError:
        rejected += 1
    else:
        raise ValueError("bad FDE accepted")

    for offset in (0x1B, 0x4D, 0x6A, 0x98, 0xBF, 0xE9, 0x130, 0x13C, 0x149, 0x14C, 0x14D, 0x152, 0x180):
        altered_target = bytearray(target)
        altered_target[offset] ^= 1
        try:
            decode_target(bytes(altered_target))
        except ValueError:
            rejected += 1
        else:
            raise ValueError(f"target mutation accepted at {offset:#x}")
    require(rejected == 18, f"negative-control count {rejected}")
    return rejected


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    data = TARGET_PATH.read_bytes()
    target = target_body(data)
    fdes = load_fde_map()
    live = None
    if args.write or not args.verify_only:
        live = compile_candidate()
        second = compile_candidate()
        require(live[:3] == second[:3], "two fresh builds differ")
        candidate, relocations, symbol, compiler = live
        if args.write:
            (HERE / "candidate.bin").write_bytes(candidate)
            (HERE / "target.disasm").write_text(disassembly(target))
            (HERE / "candidate.disasm").write_text(disassembly(candidate))
            doc = make_records(candidate, relocations, symbol, compiler, target)
            (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")

    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    candidate = (HERE / "candidate.bin").read_bytes()
    verify_records(doc, candidate, target, fdes)
    require((HERE / "target.disasm").read_text() == disassembly(target), "target disassembly drift")
    require((HERE / "candidate.disasm").read_text() == disassembly(candidate), "candidate disassembly drift")
    if live is not None:
        require(live[0] == candidate and live[1] == doc["candidate"]["relocations"], "live rebuild drift")
    controls = self_test(doc, candidate, target, fdes) if args.self_test else 0
    print(
        f"PASS unmatched evidence: target={len(target)} B {sha(target)}; "
        f"candidate={len(candidate)} B {sha(candidate)}; qualified=false; "
        f"negative_controls={controls}/18; no window or gate credit"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
