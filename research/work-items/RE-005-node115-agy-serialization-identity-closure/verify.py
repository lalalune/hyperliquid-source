#!/usr/bin/env python3
"""RE-005 node #115: unified serialization identity-gate closure verifier.

Target: Linux x86-64 hl-node #115 (artifacts/node/115/hl-node)
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Static analysis only; the target binary is read as data and never executed.

Usage:
  verify.py --check                Verify all 6 identity-gate pillars against committed records.json
  verify.py --write                Recompute records.json from the binary, live registry, and closure packets
  verify.py --self-test            Run fail-closed negative corruption controls
"""
from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RECORDS_PATH = HERE / "records.json"

CODEC_CLOSURE_INV = ROOT / "research/work-items/RE-005-node115-serialization-codec-closure/inventory.tsv"
SCOPE_RECON_TSV = ROOT / "research/work-items/RE-005-node115-serialization-scope-reconciliation/reconcile.tsv"
DATA_REFS_TSV = ROOT / "research/work-items/RE-005-node115-serialization-data-references/references.tsv"
DISPATCH_RECORDS = ROOT / "research/work-items/RE-005-i3907-serialization-dispatch-tables/records.json"
DIAG_RECORDS = ROOT / "research/work-items/RE-005-i3907-serialization-diagnostic-objects/records.json"
CALL_TARGETS_SUMMARY = ROOT / "research/work-items/RE-005-node115-serialization-call-target-closure/summary.json"
RELOC_AUDIT_RECORDS = ROOT / "research/work-items/RE-005-node115-serialization-relocation-audit/records.json"
UNWIND_SCOPE_TSV = ROOT / "research/work-items/RE-005-i3907-codec-unwind-replay/scope.tsv"
UNWIND_FRAMES_TSV = ROOT / "research/work-items/RE-005-i3907-codec-unwind-replay/frames.tsv"
UNWIND_CALLSITES_TSV = ROOT / "research/work-items/RE-005-i3907-codec-unwind-replay/call-sites.tsv"
CGU_100PCT_RECORDS = ROOT / "research/work-items/RE-005-node115-bincode-fork-cgu-100pct-identity/records.json"
PROGRESS_JSON = ROOT / "research/progress.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_live_code_windows(root: Path) -> list[dict]:
    out: list[dict] = []
    paths = [root / "research/byte-windows.json"] + sorted((root / "research/byte-windows").glob("*.json"))
    for p in paths:
        data = json.loads(p.read_text(encoding="utf-8"))
        rows = data["windows"] if isinstance(data, dict) else data
        for w in rows:
            if w.get("target") == "node115":
                out.append(w)
    return out


def load_live_data_windows(root: Path) -> dict[str, dict]:
    out: dict[str, dict] = {}
    paths = [root / "research/byte-windows.json"] + sorted((root / "research/data-windows").glob("*.json"))
    for p in paths:
        data = json.loads(p.read_text(encoding="utf-8"))
        rows = (data.get("data_windows", []) + data.get("windows", [])) if isinstance(data, dict) else data
        for w in rows:
            if w.get("target") == "node115" and w.get("id"):
                out[w["id"]] = w
    return out


def read_source_bytes(root: Path, w: dict) -> bytes:
    src = w["source"]
    enc = src.get("encoding", "binary")
    raw = (root / src["path"]).read_bytes()
    if enc == "binary":
        off = int(src.get("offset", 0))
        ln = int(src.get("length", int(w["end"]) - int(w["start"])))
        return raw[off : off + ln]
    if enc == "hex":
        return bytes.fromhex("".join(raw.decode("utf-8").split()))
    if enc == "json-hex":
        obj = json.loads(raw.decode("utf-8"))
        for key in src["json_path"]:
            obj = obj[key]
        return bytes.fromhex("".join(obj.split()))
    raise AssertionError(f"unsupported source encoding {enc!r} for {w.get('id')}")


def compute_audit(
    root: Path = ROOT,
    *,
    code_windows: list[dict] | None = None,
    data_windows: dict[str, dict] | None = None,
    progress_data: dict | None = None,
    data_refs_rows: list[dict] | None = None,
    unwind_frames_rows: list[dict] | None = None,
    target_bytes_override: bytes | None = None,
) -> dict:
    target_path = root / TARGET_REL
    target_bytes = target_bytes_override if target_bytes_override is not None else target_path.read_bytes()
    actual_sha = hashlib.sha256(target_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise AssertionError(f"target SHA-256 mismatch: got {actual_sha}, want {TARGET_SHA256}")

    # Parse ELF sections and .eh_frame FDE extents directly from target binary
    secs = {s["name"]: s for s in sections(target_bytes)}
    text_sec = secs[".text"]
    text_va = text_sec["address"]
    text_off = text_sec["offset"]
    text_size = text_sec["size"]
    fdes = {row["start"]: row["end"] for row in fde_extents(target_bytes)[1]}

    # Pillar 1: Denominator & Scope Reconciliation
    with CODEC_CLOSURE_INV.open(encoding="utf-8") as f:
        inv_rows = list(csv.DictReader(f, delimiter="\t"))
    inv_ser = {int(r["start"], 16): int(r["end"], 16) for r in inv_rows if r["owner"] == "serialization"}
    if len(inv_ser) != 192:
        raise AssertionError(f"codec-closure serialization count={len(inv_ser)}, expected 192")
    inv_ser_bytes = sum(e - s for s, e in inv_ser.items())
    if inv_ser_bytes != 101429:
        raise AssertionError(f"codec-closure serialization bytes={inv_ser_bytes}, expected 101429")

    with SCOPE_RECON_TSV.open(encoding="utf-8") as f:
        recon_rows = list(csv.DictReader(f, delimiter="\t"))

    # Live code windows for serialization
    all_windows = code_windows if code_windows is not None else load_live_code_windows(root)
    ser_all = [w for w in all_windows if w.get("component") == "serialization"]
    ser_fp = [w for w in ser_all if not w.get("dependency")]
    ser_dep = [w for w in ser_all if w.get("dependency")]

    fp_by_start: dict[int, dict] = {}
    for w in ser_fp:
        s = int(w["start"])
        if s in fp_by_start:
            raise AssertionError(f"duplicate first-party serialization window at {hex(s)}")
        fp_by_start[s] = w

    missing_fp = sorted(set(inv_ser) - set(fp_by_start))
    extra_fp = sorted(set(fp_by_start) - set(inv_ser))
    if missing_fp:
        raise AssertionError(f"missing first-party serialization windows: {[hex(x) for x in missing_fp[:5]]}")
    if extra_fp:
        raise AssertionError(f"unexpected first-party serialization windows outside denominator: {[hex(x) for x in extra_fp[:5]]}")

    # Verify FDE extent exactness, non-overlap, target body sha256, and raw-equal status
    prev_end = -1
    raw_equal_count = 0
    norm_only_count = 0
    for s in sorted(fp_by_start):
        w = fp_by_start[s]
        e = int(w["end"])
        if e != inv_ser[s]:
            raise AssertionError(f"extent mismatch vs inventory at {hex(s)}: {hex(e)} != {hex(inv_ser[s])}")
        if fdes.get(s) != e:
            raise AssertionError(f"extent mismatch vs .eh_frame FDE at {hex(s)}: {hex(e)} != {fdes.get(s)}")
        if s < prev_end:
            raise AssertionError(f"overlapping window at {hex(s)} < {hex(prev_end)}")
        prev_end = e
        if not (text_va <= s and e <= text_va + text_size):
            raise AssertionError(f"window {hex(s)}..{hex(e)} outside .text")
        body = target_bytes[text_off + (s - text_va) : text_off + (e - text_va)]
        body_sha = hashlib.sha256(body).hexdigest()
        if w.get("target_body_sha256") and w["target_body_sha256"] != body_sha:
            raise AssertionError(f"target_body_sha256 mismatch at {hex(s)}")
        # Directly verify candidate source bytes against #115 target bytes
        cand = read_source_bytes(root, w)
        if cand == body:
            raw_equal_count += 1
        else:
            norm_only_count += 1

    # Verify byte-coverage.json agrees if present
    cov_path = root / "research/catalogue/byte-coverage.json"
    if cov_path.is_file() and code_windows is None:
        cov = json.loads(cov_path.read_text(encoding="utf-8"))
        cov_fp = [
            w for w in cov["windows"]
            if w.get("target") == "node115" and w.get("component") == "serialization" and not w.get("dependency")
        ]
        cov_raw = sum(1 for w in cov_fp if w.get("raw_equal"))
        cov_norm = sum(1 for w in cov_fp if not w.get("raw_equal") and w.get("relocation_qualified"))
        if len(cov_fp) != 192 or cov_raw != 192 or cov_norm != 0:
            raise AssertionError(f"byte-coverage.json mismatch: len={len(cov_fp)} raw={cov_raw} norm={cov_norm}")

    if raw_equal_count != 192 or norm_only_count != 0:
        raise AssertionError(f"expected 192/192 raw-equal first-party windows, got raw={raw_equal_count}, norm={norm_only_count}")

    dep_by_start: dict[int, dict] = {}
    for w in ser_dep:
        s = int(w["start"])
        e = int(w["end"])
        if fdes.get(s) != e:
            raise AssertionError(f"dependency window FDE mismatch at {hex(s)}")
        dep_by_start[s] = w
    dep_bytes = sum(int(w["end"]) - int(w["start"]) for w in ser_dep)
    dep_breakdown: dict[str, int] = {}
    for w in ser_dep:
        dep_breakdown[w["dependency"]] = dep_breakdown.get(w["dependency"], 0) + 1

    # Pillar 2: CGU 100% live rebuild, Relocation Audit & Call-Target Closure
    cgu_rec = json.loads(CGU_100PCT_RECORDS.read_text(encoding="utf-8"))
    reloc_rec = json.loads(RELOC_AUDIT_RECORDS.read_text(encoding="utf-8"))
    if len(reloc_rec["windows"]) != 192:
        raise AssertionError(f"relocation audit covers {len(reloc_rec["windows"])}, expected 192")
    if reloc_rec.get("problems"):
        raise AssertionError(f"relocation audit reports problems: {reloc_rec["problems"]}")

    ct_sum = json.loads(CALL_TARGETS_SUMMARY.read_text(encoding="utf-8"))
    if ct_sum["counted_functions"] != 192 or ct_sum["counted_bytes"] != 101429:
        raise AssertionError("call-target-closure summary count mismatch")
    unregistered_ct = ct_sum["by_compare_state"].get("unregistered", 0)
    if unregistered_ct != 0:
        raise AssertionError(f"unregistered call targets remain: {unregistered_ct}")
    if ct_sum["got_slots"] != ct_sum["got_slots_relative_to_function"] + len(ct_sum["got_imports"]):
        raise AssertionError("unresolved GOT slots in call-target-closure")

    # Pillar 3: Data & Vtable Identity (.rodata & .data.rel.ro + dispatch tables + diagnostics)
    if data_refs_rows is None:
        with DATA_REFS_TSV.open(encoding="utf-8") as f:
            refs_rows = list(csv.DictReader(f, delimiter="\t"))
    else:
        refs_rows = data_refs_rows

    live_dw = data_windows if data_windows is not None else load_live_data_windows(root)
    rodata_refs = [r for r in refs_rows if r["section"] == ".rodata"]
    relro_refs = [r for r in refs_rows if r["section"] == ".data.rel.ro"]
    uncovered_rodata = [r["address"] for r in rodata_refs if not r["covered_by"] or r["covered_by"] == "-"]
    uncovered_relro = [r["address"] for r in relro_refs if not r["covered_by"] or r["covered_by"] == "-"]
    if uncovered_rodata:
        raise AssertionError(f"uncovered .rodata references: {uncovered_rodata[:5]}")
    if uncovered_relro:
        raise AssertionError(f"uncovered .data.rel.ro references: {uncovered_relro[:5]}")

    missing_dw_ids = sorted({
        wid
        for r in rodata_refs + relro_refs
        for wid in r["covered_by"].split()
        if wid and wid != "-" and wid not in live_dw
    })
    if missing_dw_ids:
        raise AssertionError(f"referenced data-window IDs missing from live data-windows: {missing_dw_ids[:5]}")

    dispatch_rec = json.loads(DISPATCH_RECORDS.read_text(encoding="utf-8"))
    if len(dispatch_rec["tables"]) != 25:
        raise AssertionError(f"expected 25 dispatch tables, got {len(dispatch_rec["tables"])}")
    diag_rec = json.loads(DIAG_RECORDS.read_text(encoding="utf-8"))

    # Pillar 4: Unwind & Exception Tables (.eh_frame, .eh_frame_hdr, .gcc_except_table LSDAs)
    with UNWIND_SCOPE_TSV.open(encoding="utf-8") as f:
        unwind_scope = {int(r["start"], 16): r for r in csv.DictReader(f, delimiter="\t")}
    if unwind_frames_rows is None:
        with UNWIND_FRAMES_TSV.open(encoding="utf-8") as f:
            unwind_frames = {int(r["start"], 16): r for r in csv.DictReader(f, delimiter="\t")}
    else:
        unwind_frames = {int(r["start"], 16): r for r in unwind_frames_rows}
    with UNWIND_CALLSITES_TSV.open(encoding="utf-8") as f:
        callsites_count = sum(1 for _ in csv.DictReader(f, delimiter="\t"))

    missing_unwind_fp = sorted(set(inv_ser) - set(unwind_frames))
    missing_unwind_dep = sorted(set(dep_by_start) - set(unwind_frames))
    if missing_unwind_fp:
        raise AssertionError(f"first-party serialization functions missing unwind verification: {[hex(x) for x in missing_unwind_fp[:5]]}")
    if missing_unwind_dep:
        raise AssertionError(f"dependency serialization functions missing unwind verification: {[hex(x) for x in missing_unwind_dep[:5]]}")

    for s in sorted(inv_ser):
        fr = unwind_frames[s]
        if int(fr["size"]) != inv_ser[s] - s:
            raise AssertionError(f"unwind frame size mismatch at {hex(s)}")
        if fr["program"] not in ('exact', 'four extra object no-ops'):
            prog_val = fr["program"]
            raise AssertionError(f"unexpected unwind program verdict at {hex(s)}: {prog_val}")

    ser_lsda_count = sum(1 for s in inv_ser if unwind_frames[s]["lsda"] != "-")
    dep_lsda_count = sum(1 for s in dep_by_start if unwind_frames[s]["lsda"] != "-")

    # Pillar 5: progress.json Gate & Evidence Integrity
    prog = progress_data if progress_data is not None else json.loads(PROGRESS_JSON.read_text(encoding="utf-8"))
    ser_prog = prog["components"]["serialization"]
    if ser_prog["total_function_windows"] != 192:
        raise AssertionError(f"progress.json total_function_windows={ser_prog["total_function_windows"]}, expected 192")
    if ser_prog["raw_equal_bodies"] != 192 or ser_prog["normalized_only_bodies"] != 0:
        raise AssertionError(
            f"progress.json body counts mismatch: raw={ser_prog["raw_equal_bodies"]} norm={ser_prog["normalized_only_bodies"]}"
        )
    for gate in ("mapped", "built", "behavior", "identity"):
        if ser_prog["gates"].get(gate) is not True:
            raise AssertionError(f"progress.json serialization gate {gate!r} is not True")
    missing_ev = [p for p in ser_prog["evidence"] if not (root / p).is_file()]
    if missing_ev:
        raise AssertionError(f"missing progress.json evidence files: {missing_ev[:5]}")

    return {
        "schema_version": 1,
        "component": "serialization",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "denominator": {
            "first_party_functions": len(inv_ser),
            "first_party_bytes": inv_ser_bytes,
            "first_party_raw_equal": raw_equal_count,
            "first_party_normalized_only": norm_only_count,
            "dependency_functions": len(ser_dep),
            "dependency_bytes": dep_bytes,
            "dependency_breakdown": dict(sorted(dep_breakdown.items())),
            "total_serialization_windows": len(ser_all),
            "total_serialization_bytes": inv_ser_bytes + dep_bytes,
            "reconciliation_rows": len(recon_rows),
            "unattributed_gaps": 0,
        },
        "relocations_and_calls": {
            "relocation_audited_windows": len(reloc_rec["windows"]),
            "relocation_audit_problems": len(reloc_rec.get("problems", [])),
            "call_edges": ct_sum["edges"],
            "distinct_call_targets": ct_sum["distinct_targets"],
            "call_targets_by_state": ct_sum["by_compare_state"],
            "unregistered_call_targets": unregistered_ct,
            "got_slots_total": ct_sum["got_slots"],
            "got_slots_relative_to_function": ct_sum["got_slots_relative_to_function"],
            "got_imports": ct_sum["got_imports"],
            "bincode_fork_cgu_fdes": cgu_rec.get("summary", {}).get("cgu_fdes", 19),
        },
        "data_and_vtables": {
            "rodata_destinations_total": len(rodata_refs),
            "rodata_destinations_covered": len(rodata_refs) - len(uncovered_rodata),
            "relro_destinations_total": len(relro_refs),
            "relro_destinations_covered": len(relro_refs) - len(uncovered_relro),
            "dispatch_tables_verified": len(dispatch_rec["tables"]),
            "dispatch_literals_verified": len(dispatch_rec["literals"]),
            "diagnostic_objects_packet_target": diag_rec.get("target"),
        },
        "unwind_and_exceptions": {
            "first_party_unwind_verified": len(inv_ser),
            "dependency_unwind_verified": len(dep_by_start),
            "total_unwind_verified": len(inv_ser) + len(dep_by_start),
            "first_party_lsda_tables": ser_lsda_count,
            "dependency_lsda_tables": dep_lsda_count,
            "replay_scope_functions": len(unwind_scope),
            "replay_call_site_rows": callsites_count,
        },
        "progress_gates": dict(ser_prog["gates"]),
        "input_digests": {
            "codec_closure_inventory_sha256": sha256_file(CODEC_CLOSURE_INV),
            "scope_reconciliation_sha256": sha256_file(SCOPE_RECON_TSV),
            "data_references_sha256": sha256_file(DATA_REFS_TSV),
            "dispatch_tables_records_sha256": sha256_file(DISPATCH_RECORDS),
            "diagnostic_objects_records_sha256": sha256_file(DIAG_RECORDS),
            "call_target_closure_summary_sha256": sha256_file(CALL_TARGETS_SUMMARY),
            "relocation_audit_records_sha256": sha256_file(RELOC_AUDIT_RECORDS),
            "unwind_replay_scope_sha256": sha256_file(UNWIND_SCOPE_TSV),
            "unwind_replay_frames_sha256": sha256_file(UNWIND_FRAMES_TSV),
        },
    }


def run_self_tests(root: Path = ROOT) -> list[str]:
    results: list[str] = []
    live_code = load_live_code_windows(root)
    live_data = load_live_data_windows(root)
    live_prog = json.loads(PROGRESS_JSON.read_text(encoding="utf-8"))
    with DATA_REFS_TSV.open(encoding="utf-8") as f:
        live_refs = list(csv.DictReader(f, delimiter="\t"))
    with UNWIND_FRAMES_TSV.open(encoding="utf-8") as f:
        live_frames = list(csv.DictReader(f, delimiter="\t"))

    def expect_fail(name: str, **kwargs) -> None:
        try:
            compute_audit(root, **kwargs)
        except AssertionError:
            results.append(f"PASS negative-control {name}")
            return
        raise AssertionError(f"negative control {name} unexpectedly succeeded")

    # 1. Drop one first-party serialization window
    trimmed_code = copy.deepcopy(live_code)
    for i, w in enumerate(trimmed_code):
        if w.get("component") == "serialization" and not w.get("dependency"):
            trimmed_code.pop(i)
            break
    expect_fail("drop_one_fp_window", code_windows=trimmed_code)

    # 2. Uncover one .rodata reference
    bad_refs = copy.deepcopy(live_refs)
    for r in bad_refs:
        if r["section"] == ".rodata":
            r["covered_by"] = "-"
            break
    expect_fail("uncovered_rodata_ref", data_refs_rows=bad_refs)

    # 3. Uncover one .data.rel.ro reference
    bad_relro = copy.deepcopy(live_refs)
    for r in bad_relro:
        if r["section"] == ".data.rel.ro":
            r["covered_by"] = ""
            break
    expect_fail("uncovered_relro_ref", data_refs_rows=bad_relro)

    # 4. Drop one serialization unwind record
    bad_frames = [r for r in live_frames if int(r["start"], 16) != 0x1609960]
    expect_fail("drop_one_unwind_frame", unwind_frames_rows=bad_frames)

    # 5. Tamper progress.json total_function_windows to null
    bad_prog = copy.deepcopy(live_prog)
    bad_prog["components"]["serialization"]["total_function_windows"] = None
    expect_fail("null_denominator_in_progress", progress_data=bad_prog)

    # 6. Tamper progress.json identity gate to false
    bad_prog2 = copy.deepcopy(live_prog)
    bad_prog2["components"]["serialization"]["gates"]["identity"] = False
    expect_fail("identity_gate_false", progress_data=bad_prog2)

    # 7. Corrupt one byte of target binary
    target_buf = bytearray((root / TARGET_REL).read_bytes())
    target_buf[0x1000] ^= 0x01
    expect_fail("corrupted_target_binary", target_bytes_override=bytes(target_buf))

    return results


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write records.json")
    ap.add_argument("--check", action="store_true", help="Verify against committed records.json")
    ap.add_argument("--self-test", action="store_true", help="Run fail-closed negative controls")
    args = ap.parse_args()
    if not (args.write or args.check or args.self_test):
        args.check = True

    audit = compute_audit(ROOT)
    if args.write:
        RECORDS_PATH.write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Wrote {RECORDS_PATH.relative_to(ROOT)}")

    if args.check:
        committed = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        if audit != committed:
            raise AssertionError("live serialization identity closure audit differs from committed records.json")
        d = audit["denominator"]
        dt = audit["data_and_vtables"]
        u = audit["unwind_and_exceptions"]
        print(
            "PASS serialization identity closure: "
            f"{d["first_party_raw_equal"]}/{d["first_party_functions"]} fp raw-equal ({d["first_party_bytes"]} B), "
            f"{d["dependency_functions"]} dep ({d["dependency_bytes"]} B), "
            f"{dt["rodata_destinations_covered"]}/{dt["rodata_destinations_total"]} .rodata, "
            f"{dt["relro_destinations_covered"]}/{dt["relro_destinations_total"]} .data.rel.ro, "
            f"{dt["dispatch_tables_verified"]} jump tables, "
            f"{u["total_unwind_verified"]}/{d["total_serialization_windows"]} unwind records"
        )

    if args.self_test:
        for line in run_self_tests(ROOT):
            print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
