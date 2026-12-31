#!/usr/bin/env python3
"""DEF-08 (#3912): Verify true first-party #115 action-wire EIP-712 & error-template entrypoints.

Explicitly separates the three library helper FDEs previously listed in
`RE-010-node115-action-wire-closure/records.json` (`0x44e5db0` alloc::slice::Concat::concat,
`0x1680500` core::fmt::write, `0x169e950` ethers_core::EIP712Domain::separator) from the true
first-party node #115 `action-wire` entrypoints:
  - 38 user-signed action EIP-712 digest wrappers in the relocated slot table 0x64ea840..0x64eab28
  - 7 L1/MultiSig signing & struct-hash entrypoints (0x36aadf0, 0x421bb70, 0x3d38530, 0x14ceb60,
    0x3bc9b20, 0x3bca050, 0x4303490)
  - 5 error Display/template-formatter entrypoints (0x46ef710 UserError::fmt calling 0x1680500 via
    GOT 0x64df6f0, 0x46f3210 public error-code lookup, and the 3 ActionError reply converters
    0x25f77a0, 0x46de430, 0x4e4c690)
  - 2 core 92-variant action wire dispatchers (0x36c3180 method dispatcher, 0x2bce570 serializer)
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from action_wire_signing_digest_115 import Image  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
SIGNING_ACTIONS_TSV = "research/work-items/action-wire-signing-digest-115/actions.tsv"
SLOT_TABLE_START = 0x64EA840
SLOT_TABLE_END = 0x64EAB28
CORE_FMT_WRITE_GOT = 0x64DF6F0

LIBRARY_HELPERS = [
    ("alloc_slice_concat", 0x44E5DB0, "rust-alloc", "alloc::slice::Concat::concat (library helper, NOT first-party EIP-712 digest)"),
    ("core_fmt_write", 0x1680500, "rust-core", "core::fmt::write (library helper via GOT 0x64df6f0, NOT first-party template decoder)"),
    ("ethers_eip712_domain_separator", 0x169E950, "vendored-crates", "ethers_core::EIP712Domain::separator (vendored crate helper)"),
]

FIRST_PARTY_CORE = [
    ("l1_signer_direct_entry", 0x36AADF0, "eip712-signing"),
    ("l1_signer_inner_entry", 0x421BB70, "eip712-signing"),
    ("l1_signer_outer_entry", 0x3D38530, "eip712-signing"),
    ("l1_agent_struct_hash", 0x14CEB60, "eip712-signing"),
    ("multisig_send_struct_hash", 0x3BC9B20, "eip712-signing"),
    ("multisig_send_type_hash", 0x3BCA050, "eip712-signing"),
    ("typed_signing_error", 0x4303490, "eip712-signing"),
    ("user_error_display_fmt_418", 0x46EF710, "error-template-display"),
    ("public_error_code_lookup", 0x46F3210, "error-template-display"),
    ("action_error_reply_converter_1", 0x25F77A0, "error-template-display"),
    ("action_error_reply_converter_2", 0x46DE430, "error-template-display"),
    ("action_error_reply_converter_3", 0x4E4C690, "error-template-display"),
    ("action_92_method_dispatcher", 0x36C3180, "action-enum-dispatch"),
    ("action_92_serializer", 0x2BCE570, "action-enum-dispatch"),
]

DECODER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def load_image(blob: bytes) -> Image:
    require(len(blob) == TARGET_SIZE and sha256_bytes(blob) == TARGET_SHA256,
            "Target node #115 size/digest mismatch")
    return Image(blob)


def direct_and_got_calls(img: Image, rel: dict[int, int], va: int) -> tuple[int, int, str, set[int], set[tuple[int, int | None]]]:
    s, e = img.exact_fde(va)
    body = img.blob[img.offset(s) : img.offset(e)]
    calls: set[int] = set()
    got_calls: set[tuple[int, int | None]] = set()
    for ins in DECODER.disasm(body, s):
        if ins.mnemonic == "call":
            if ins.bytes[0] == 0xE8:
                calls.add(ins.address + ins.size + struct.unpack_from("<i", ins.bytes, 1)[0])
            elif ins.bytes[:2] == b"\xff\x15":
                slot = ins.address + ins.size + struct.unpack_from("<i", ins.bytes, 2)[0]
                got_calls.add((slot, rel.get(slot)))
    return s, e, sha256_bytes(body), calls, got_calls


def verify_bindings(root: Path, blob: bytes | None = None) -> dict:
    raw = (root / TARGET_REL).read_bytes() if blob is None else blob
    img = load_image(raw)
    rel = img.relative()

    # Verify GOT slot 0x64df6f0 resolves to core::fmt::write (0x1680500)
    require(rel.get(CORE_FMT_WRITE_GOT) == 0x1680500, "GOT 0x64df6f0 does not resolve to 0x1680500")

    # Authenticate library helper FDEs and ensure strict disjointness from first-party set
    lib_vas = {va for _, va, _, _ in LIBRARY_HELPERS}
    library_records = []
    for name, va, dep_kind, role in LIBRARY_HELPERS:
        s, e, body_sha, _, _ = direct_and_got_calls(img, rel, va)
        library_records.append({
            "name": name,
            "start": s,
            "end": e,
            "bytes": e - s,
            "body_sha256": body_sha,
            "attribution": dep_kind,
            "role": role,
        })

    # Authenticate all 14 core first-party entrypoints
    core_records = []
    for name, va, category in FIRST_PARTY_CORE:
        require(va not in lib_vas, f"Library helper VA {va:#x} misclassified as first-party")
        s, e, body_sha, calls, got_calls = direct_and_got_calls(img, rel, va)
        edges = []
        if va == 0x46EF710:
            require((CORE_FMT_WRITE_GOT, 0x1680500) in got_calls,
                    "0x46ef710 UserError::fmt missing call to core::fmt::write via GOT 0x64df6f0")
            edges.append({"kind": "got-call", "slot": CORE_FMT_WRITE_GOT, "target": 0x1680500, "callee": "core::fmt::write"})
        if va in (0x25F77A0, 0x46DE430, 0x4E4C690):
            require((0x64E28A0, 0x46EF710) in got_calls,
                    f"{va:#x} error reply converter missing call to UserError::fmt via GOT 0x64e28a0")
            require((0x64E5FA8, 0x46F3210) in got_calls,
                    f"{va:#x} error reply converter missing call to public_error_code_lookup via GOT 0x64e5fa8")
            edges.append({"kind": "got-call", "slot": 0x64E28A0, "target": 0x46EF710, "callee": "UserError::fmt"})
            edges.append({"kind": "got-call", "slot": 0x64E5FA8, "target": 0x46F3210, "callee": "public_error_code_lookup"})
        core_records.append({
            "name": name,
            "category": category,
            "start": s,
            "end": e,
            "bytes": e - s,
            "body_sha256": body_sha,
            "verified_edges": edges,
        })

    # Authenticate all 38 user-signed EIP-712 digest wrappers from action-wire-signing-digest-115
    tsv_path = root / SIGNING_ACTIONS_TSV
    with tsv_path.open("r", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle, delimiter="\t"))
    require(len(rows) == 38, f"Expected 38 user-signed EIP-712 wrappers, got {len(rows)}")

    wrapper_records = []
    seen_wrappers: set[int] = set()
    for row in rows:
        va = int(row["wrapper"], 16)
        require(va not in lib_vas, f"Library helper {va:#x} cannot be a user-signed EIP-712 wrapper")
        require(va not in seen_wrappers, f"Duplicate wrapper VA {va:#x}")
        seen_wrappers.add(va)
        s, e, body_sha, calls, got_calls = direct_and_got_calls(img, rel, va)
        table_edges = sorted((sl, tgt) for sl, tgt in got_calls if SLOT_TABLE_START <= sl < SLOT_TABLE_END)
        require(len(table_edges) >= 1,
                f"Wrapper {va:#x} missing call through relocated slot table 0x64ea840..0x64eab28")
        require(0x169E950 in calls or any(t == 0x169E950 for _, t in got_calls),
                f"Wrapper {va:#x} missing call to EIP712Domain::separator (0x169e950)")
        wrapper_records.append({
            "action": row["action"],
            "encode_type": row["encode_type"],
            "start": s,
            "end": e,
            "bytes": e - s,
            "body_sha256": body_sha,
            "slot_table_calls": [{"slot": sl, "target": tgt} for sl, tgt in table_edges],
            "calls_eip712_domain_separator": True,
        })
    wrapper_records.sort(key=lambda r: r["start"])

    # Verify strict disjointness across all 52 first-party + 3 library FDEs
    all_fp_vas = {r["start"] for r in core_records} | {r["start"] for r in wrapper_records}
    require(len(all_fp_vas) == 52, f"Expected 52 distinct first-party entrypoints, got {len(all_fp_vas)}")
    require(not (all_fp_vas & lib_vas), "Overlap between first-party and library helper VAs")

    return {
        "schema_version": 1,
        "issue": 3912,
        "defect": "DEF-08",
        "component": "action-wire",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "slot_table_range": [SLOT_TABLE_START, SLOT_TABLE_END],
        "summary": {
            "library_helper_fdes": len(library_records),
            "library_helper_bytes": sum(r["bytes"] for r in library_records),
            "first_party_core_entrypoints": len(core_records),
            "first_party_eip712_wrappers": len(wrapper_records),
            "total_first_party_entrypoints": len(core_records) + len(wrapper_records),
            "total_first_party_bytes": sum(r["bytes"] for r in core_records) + sum(r["bytes"] for r in wrapper_records),
        },
        "library_helpers": library_records,
        "first_party_core_entrypoints": core_records,
        "user_signed_eip712_wrappers": wrapper_records,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    doc = verify_bindings(ROOT)
    out_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    target_json = HERE / "records.json"
    if args.write:
        target_json.write_bytes(out_bytes)
        print(f"WROTE records.json: {doc['summary']}")
    else:
        require(target_json.read_bytes() == out_bytes, "records.json differs from live #115 verification")
        print(f"CHECK PASS: {doc['summary']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
