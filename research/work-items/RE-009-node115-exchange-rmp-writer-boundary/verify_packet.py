#!/usr/bin/env python3
"""Offline verifier for the RE-009 exchange RMP writer boundary packet.

Never executes target code and never fetches missing artifacts. Authenticates
packet files, enforces frozen not-run/authorization state, and checks pinned
repository evidence and registry overlaps when a repo root is available.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
TARGET_REL = "artifacts/node/115/hl-node"
FDE_START = 0x3C13960
FDE_END = 0x3C154C1
FDE_SIZE = 7009
FDE_BODY_SHA256 = "290b189680a9d08a432c8da1c696f5975e6aa88d33bef5d40eb40248ae43d54d"
PACKET_FILES = (
    "README.md", "cases.json", "census.json", "checks.txt",
    "plan.json", "records.json", "verify_packet.py",
)
EXPECTED_FIXTURES = 12
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._/-]+)$")
FIXTURE_IDS = (
    "rmp-state-01-outer-inner-map-headers",
    "rmp-state-02-exchange-key-writer",
    "rmp-state-03-options-named-flag-one",
    "rmp-state-04-options-named-flag-zero",
    "rmp-state-05-complete-field-order",
    "rmp-state-06-known-field-offsets",
    "rmp-state-07-map-header-growth-error",
    "rmp-state-08-first-field-failure",
    "rmp-state-09-child-writer-dispatch",
    "rmp-state-10-buffer-capacity-state",
    "rmp-state-11-caller-and-reachability",
    "rmp-state-12-success-result-cleanup",
)
EXPECTED_RE009_REFS = (
    "RE-009-abci-state-export-115",
    "RE-009-i3923-abci-aqav2-map-fields",
    "RE-009-i3923-abci-aqav2-token",
    "RE-009-i3923-abci-checkpoint-context",
    "RE-009-i3923-abci-large-structs-wave11",
    "RE-009-i3923-abci-msc-field",
    "RE-009-i3923-abci-nonce-set-sequence",
    "RE-009-i3923-abci-option-f64-field",
    "RE-009-i3923-abci-ownership-guard-layouts",
    "RE-009-i3923-abci-ownership-guard-staging",
    "RE-009-i3923-abci-priority-tracker-field",
    "RE-009-i3923-abci-required-f64-fields",
    "RE-009-i3923-abci-rmp-serde-wave12",
    "RE-009-node115-abci-atomic-ptc-rmp-serialize",
    "RE-009-node115-abci-inventory-v2",
    "RE-009-node115-abci-owner-evidence",
    "RE-009-node115-abci-rmp-l1map-address-time-serialize-field",
    "RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field",
    "RE-009-node115-abci-rmp-l1map-staking-wide-row-serialize-fields",
    "RE-009-node115-abci-rmp-l1map-token-pxs-serialize-field",
    "RE-009-node115-abci-rmp-module-enum-serialize-fields",
    "RE-009-node115-abci-state-writer-copies",
    "RE-009-node115-abci-third-writer-field-copies",
    "RE-009-node115-checkpoint-cadence-export",
    "RE-009-state-export-route-115",
)
EXPECTED_OTHER_REFS = (
    "RE-001-node115-compact-referrer-rows",
    "RE-001-node115-driver-timing",
    "RE-001-node115-fde-residual-ledger",
    "RE-001-node115-fde-residual-ledger-s3",
    "RE-001-node115-foundation-fde-twins",
    "RE-001-node115-l1-envelope",
    "RE-001-node115-l1-fee-visitor",
    "RE-001-node115-l1-history-asset",
    "RE-001-node115-l1-margin-closure",
    "RE-001-node115-l1-ownership",
    "RE-001-node115-l1-settled-fields",
    "RE-001-node115-l1-size-readers",
    "RE-001-node115-l1-tracker-drop",
    "RE-001-node115-raw-signature-tracker-owner",
    "RE-001-node115-residual-spot-infos",
    "RE-001-node115-residual-user-volumes",
    "RE-004-fees-time-writers",
    "RE-004-node115-fee-field-owners",
    "RE-004-node115-fees-owner-inventory",
    "RE-007-node115-hip3-disabled-state-writer",
    "RE-008-user-value-text-writer-115",
    "RE-010-node115-exchange-perp-match-entry",
    "RE-011-i3917-bridge-upper-residuals",
    "RE-016-state-writer-115",
    "RE-017-node115-replay-delay-wire-key",
)
EXPECTED_EVIDENCE_PATHS = (
    "docs/TASKS.md",
    "docs/PROGRESS.md",
    "research/byte-windows.json",
    "research/work-items/RE-009-abci-state-export-115/README.md",
    "research/work-items/RE-009-abci-state-export-115/extents.tsv",
    "research/work-items/RE-008-user-value-text-writer-115/README.md",
    "research/work-items/RE-009-node115-abci-third-writer-field-copies/README.md",
    "research/work-items/RE-009-node115-abci-state-writer-copies/README.md",
    "research/work-items/RE-009-state-export-route-115/README.md",
    "research/work-items/RE-001-node115-fde-residual-ledger/residual.tsv",
    "research/work-items/RE-009-node115-abci-owner-evidence/evidence.tsv",
    "research/work-items/RE-016-state-writer-115/README.md",
    "research/work-items/RE-009-i3923-abci-rmp-serde-wave12/README.md",
)

SNAPSHOT_EVIDENCE_PATHS = ("docs/PROGRESS.md", "research/byte-windows.json")


class VerificationError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path) -> dict:
    require(path.is_file(), f"missing required file: {path.name}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise VerificationError(f"invalid JSON in {path.name}: {exc}") from exc
    require(isinstance(data, dict), f"{path.name} must contain a JSON object")
    return data


def verify_manifest(packet_dir: Path) -> dict[str, str]:
    manifest_path = packet_dir / "MANIFEST.sha256"
    require(manifest_path.is_file(), "missing MANIFEST.sha256")
    try:
        lines = manifest_path.read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise VerificationError(f"MANIFEST.sha256 is not UTF-8: {exc}") from exc
    entries = []
    for number, line in enumerate(lines, 1):
        match = MANIFEST_RE.fullmatch(line)
        require(match is not None, f"MANIFEST.sha256 line {number} is malformed")
        digest, rel = match.group(1), match.group(2)
        require(not rel.startswith("/"), f"absolute path in manifest: {rel}")
        require(".." not in Path(rel).parts, f"path traversal in manifest: {rel}")
        entries.append((rel, digest))
    rels = [rel for rel, _ in entries]
    require(len(rels) == len(set(rels)), "duplicate entries in MANIFEST.sha256")
    require(rels == sorted(rels), "MANIFEST.sha256 entries must be sorted")
    require(tuple(rels) == PACKET_FILES, "MANIFEST.sha256 must list exactly the 7 packet files")
    for rel, expected in entries:
        path = packet_dir / rel
        require(path.is_file(), f"manifest file missing: {rel}")
        actual = sha256_file(path)
        require(actual == expected, f"manifest digest mismatch for {rel}: expected {expected}, got {actual}")
    return dict(entries)


def inspect_artifact(path: Path) -> dict:
    if not path.exists():
        return {"available": False, "kind": "absent"}
    require(path.is_file(), f"artifact path is not a regular file: {path}")
    size = path.stat().st_size
    with path.open("rb") as handle:
        head = handle.read(256)
    if head.startswith(b"\x7fELF"):
        digest = sha256_file(path)
        require(size == TARGET_SIZE and digest == TARGET_SHA256,
                "ELF artifact rejected: digest/size does not match the pinned node #115 target")
        return {"available": True, "kind": "elf", "sha256": digest, "size_bytes": size}
    try:
        text = path.read_text(encoding="ascii")
    except UnicodeDecodeError as exc:
        raise VerificationError("artifact rejected: neither pinned ELF nor Git LFS pointer") from exc
    lines = text.splitlines()
    require(len(lines) == 3
            and lines[0] == "version https://git-lfs.github.com/spec/v1"
            and lines[1].startswith("oid sha256:")
            and lines[2].startswith("size "),
            "artifact rejected: bytes are neither a pinned Git LFS pointer nor the pinned target ELF")
    oid = lines[1].split(":", 1)[1]
    try:
        declared_size = int(lines[2].split(" ", 1)[1])
    except ValueError as exc:
        raise VerificationError("artifact rejected: malformed LFS pointer size") from exc
    require(oid == TARGET_SHA256 and declared_size == TARGET_SIZE,
            "Git LFS pointer rejected: oid/size does not match the pinned node #115 target")
    return {"available": False, "kind": "git_lfs_pointer", "sha256": sha256_file(path),
            "size_bytes": size, "lfs_oid_sha256": oid, "lfs_declared_size_bytes": declared_size}


def progress_counts(text: str) -> dict:
    rows = [line for line in text.splitlines() if line.startswith("| [")]
    re009 = [line for line in rows if "RE-009" in line]
    return {
        "all_rows_total": len(rows),
        "re009_rows_total": len(re009),
        "re009_rows_0x3c13960": sum("3c13960" in line.lower() for line in re009),
        "all_rows_0x3c13960": sum("3c13960" in line.lower() for line in rows),
        "re009_rows_rmp": sum("rmp" in line.lower() for line in re009),
        "re009_rows_serializer": sum("serializer" in line.lower() for line in re009),
        "re009_rows_exchange_state": sum("exchange-state" in line.lower() for line in re009),
        "re009_rows_state_export": sum("state_export" in line.lower() for line in re009),
    }


# The historical census remains frozen. The only permitted live overlap is
# the separately reviewed, relocation-qualified writer and its generated row.
SUCCESSOR = "research/byte-windows/abci-exchange-writer.json"
SUCCESSOR_WINDOW = "6dcec9321f9905197b5be173786a20e60e8c1a2135953c358cd53b85d21e9ff1"
SUCCESSOR_EVIDENCE = "6969d0c03cbe5001a97cda4c1c51b5a0549f568d72ade979e345bbb842acc5e5"
SUCCESSOR_ROW = (
    "| [Compact ABCI Exchange writer with 59 fields and nested records]"
    "(../research/work-items/RE-009-node115-agy-abci-relocation-fields/records.json) | "
    "`0x3c13960..0x3c154c1` | audited relocation-field placement (RE-009-node115-agy-abci-relocation-fields); "
    "zero non-relocation bytes modified | 7,009/7,009 (100.00%) |"
)
LIVE_ZERO_COUNTS = ("re009_rows_0x3c13960", "all_rows_0x3c13960",
                    "re009_rows_exchange_state", "re009_rows_state_export")


def verify_progress(repo_root: Path, census: dict, snapshot: bytes | None,
                    successor: bool = False) -> None:
    progress = census["progress_census"]
    if snapshot is not None:
        actual = progress_counts(snapshot.decode("utf-8", errors="replace"))
        for key, value in actual.items():
            require(progress.get(key) == value,
                    f"progress census mismatch for {key}: {progress.get(key)} != {value}")
    lines = (repo_root / "docs/PROGRESS.md").read_text(encoding="utf-8", errors="replace").splitlines()
    if successor:
        require(lines.count(SUCCESSOR_ROW) == 1, "expected one generated Exchange writer row")
        lines.remove(SUCCESSOR_ROW)
    live = progress_counts("\n".join(lines))
    for key in LIVE_ZERO_COUNTS:
        require(progress.get(key) == 0 and live[key] == 0,
                f"docs/PROGRESS.md now has {live[key]} rows for {key}; the boundary gap no longer holds")


def snapshot_blob(repo_root: Path, commit: str, rel: str) -> bytes | None:
    """The committed bytes of rel at commit, or None when history is absent (shallow clone)."""
    try:
        done = subprocess.run(["git", "-C", str(repo_root), "cat-file", "blob", f"{commit}:{rel}"],
                              capture_output=True, check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def verify_extent_and_residual_evidence(repo_root: Path) -> None:
    extents = repo_root / "research/work-items/RE-009-abci-state-export-115/extents.tsv"
    header = extents.read_text(encoding="utf-8").splitlines()[0].split("\t")
    rows = [line.split("\t") for line in extents.read_text(encoding="utf-8").splitlines()[1:] if line]
    row = next((parts for parts in rows if parts and parts[0] == "binary_serializer"), None)
    require(row is not None, "extents.tsv missing binary_serializer row")
    record = dict(zip(header, row))
    require(int(record["start"], 16) == FDE_START and int(record["end"], 16) == FDE_END,
            "extents.tsv FDE range mismatch for binary_serializer")
    require(int(record["length"]) == FDE_SIZE and record["sha256"] == FDE_BODY_SHA256,
            "extents.tsv size/hash mismatch for binary_serializer")
    require(record["fde"] == "0xe51184" and record["cie"] == "0xca6ed8",
            "extents.tsv FDE/CIE record mismatch")
    residual = repo_root / "research/work-items/RE-001-node115-fde-residual-ledger/residual.tsv"
    found = None
    for line in residual.read_text(encoding="utf-8").splitlines():
        if line.lower().startswith("0x3c13960\t"):
            found = line.split("\t")
            break
    require(found is not None, "residual.tsv missing 0x3c13960 row")
    require(int(found[1], 16) == FDE_END and int(found[2]) == FDE_SIZE,
            "residual.tsv row does not reconcile 0x3c13960 size/end")


def verify_repo_evidence(repo_root: Path, census: dict) -> dict:
    evidence_files = census["evidence_files"]
    require(tuple(item["path"] for item in evidence_files) == EXPECTED_EVIDENCE_PATHS,
            "census evidence path list/order mismatch")
    live_checked = snapshots = snapshots_verified = 0
    progress_snapshot = None
    for item in evidence_files:
        path = repo_root / item["path"]
        require(path.is_file(), f"repo evidence file missing: {item['path']}")
        if item["path"] in SNAPSHOT_EVIDENCE_PATHS:
            # Regenerated by `make catalogue` or by every registration: pinned as the committed
            # snapshot the census was taken from, not as the live file.
            require(item.get("snapshot_commit") == census.get("generated_from_commit"),
                    f"snapshot evidence {item['path']} must name the census commit")
            snapshots += 1
            blob = snapshot_blob(repo_root, item["snapshot_commit"], item["path"])
            if blob is not None:
                require(hashlib.sha256(blob).hexdigest() == item["sha256"] and len(blob) == item["bytes"],
                        f"snapshot evidence hash mismatch for {item['path']} at {item['snapshot_commit']}")
                snapshots_verified += 1
                if item["path"] == "docs/PROGRESS.md":
                    progress_snapshot = blob
            continue
        require("snapshot_commit" not in item, f"live evidence {item['path']} cannot be a snapshot")
        actual = sha256_file(path)
        require(actual == item["sha256"],
                f"repo evidence hash mismatch for {item['path']}: expected {item['sha256']}, got {actual}")
        require(path.stat().st_size == item["bytes"],
                f"repo evidence byte size mismatch for {item['path']}")
        live_checked += 1
    require(snapshots == len(SNAPSHOT_EVIDENCE_PATHS), "census must pin both regenerated files as snapshots")
    verify_extent_and_residual_evidence(repo_root)
    registry = verify_windows(repo_root)
    verify_progress(repo_root, census, progress_snapshot, bool(registry["verified_successors"]))
    return {"evidence_files_checked": live_checked, "snapshot_evidence_files": snapshots,
            "snapshot_evidence_verified": snapshots_verified, **registry}


def reviewed_row(repo_root: Path, window: dict) -> dict:
    """The row below one that only filled its relocation fields and now holds all bytes of the target."""
    prior = window.get("prior_candidate")
    filled = {"source", "source_kind", "evidence", "relocations", "prior_candidate"}
    if (not isinstance(prior, dict) or window.get("relocations") is not None
            or {k: v for k, v in window.items() if k not in filled} != {k: v for k, v in prior.items() if k not in filled}):
        return window
    source = window["source"]
    body = (repo_root / source["path"]).read_bytes()[source["offset"]:source["offset"] + source["length"]]
    require(hashlib.sha256(body).hexdigest() == source["body_sha256"] == window["target_body_sha256"],
            "Exchange writer placement digest mismatch")
    return prior


def verify_windows(repo_root: Path) -> dict:
    registry_files = [repo_root / "research/byte-windows.json"]
    shard_dir = repo_root / "research/byte-windows"
    if shard_dir.is_dir():
        registry_files.extend(sorted(shard_dir.glob("*.json")))
    overlaps = successors = 0
    for path in registry_files:
        require(path.is_file(), f"registered byte-window file missing: {path}")
        data = json.loads(path.read_text(encoding="utf-8"))
        windows = data.get("windows", []) if isinstance(data, dict) else data
        for window in windows:
            if window.get("start", -1) < FDE_END and FDE_START < window.get("end", -1):
                overlaps += 1
                window = reviewed_row(repo_root, window)
                canonical = json.dumps(window, sort_keys=True, separators=(",", ":")).encode()
                if path == repo_root / SUCCESSOR and hashlib.sha256(canonical).hexdigest() == SUCCESSOR_WINDOW:
                    source = window["source"]
                    require(sha256_file(repo_root / source["path"]) == source["body_sha256"]
                            and sha256_file(repo_root / window["evidence"]) == SUCCESSOR_EVIDENCE,
                            "Exchange writer evidence digest mismatch")
                    successors += 1
    require(overlaps == successors <= 1,
            f"overlap detected: {overlaps} registered byte windows overlap 0x3c13960..0x3c154c1")
    return {"byte_window_files_checked": len(registry_files), "registry_overlaps": overlaps,
            "verified_successors": successors}


def verify_packet(packet_dir: Path, repo_root: Path | None = None) -> dict:
    packet_dir = packet_dir.resolve()
    require(packet_dir.is_dir(), f"packet directory missing: {packet_dir}")
    manifest = verify_manifest(packet_dir)
    plan = load_json(packet_dir / "plan.json")
    census = load_json(packet_dir / "census.json")
    cases = load_json(packet_dir / "cases.json")
    records = load_json(packet_dir / "records.json")
    readme = (packet_dir / "README.md").read_text(encoding="utf-8")
    checks = (packet_dir / "checks.txt").read_text(encoding="utf-8")
    require("RE-009" in readme and TARGET_SHA256 in readme, "README must pin RE-009 and target digest")
    require("not_run" in readme and "not_authorized" in readme,
            "README must state not-run/authorization boundaries")
    require("MANIFEST.sha256" in checks and "mutation" in checks.lower(),
            "checks.txt must record manifest/mutation controls")

    require(plan.get("schema") == "re009-exchange-rmp-writer-plan-v1", "wrong plan schema")
    require(plan.get("task_id") == "RE-009" and plan.get("component_id") == "abci", "plan task/component mismatch")
    require(plan["target"].get("sha256") == TARGET_SHA256, "plan target digest mismatch")
    require(plan["target"].get("size_bytes") == TARGET_SIZE, "plan target size mismatch")
    require(plan["claim_status"].get("target_behavior") == "unresolved_not_run",
            "plan target behavior must be unresolved_not_run")
    boundary = plan["function_boundary"]
    require(boundary.get("fde_start") == "0x3c13960" and boundary.get("fde_end_exclusive") == "0x3c154c1",
            "plan FDE boundary mismatch")
    require(boundary.get("size_bytes") == FDE_SIZE and boundary.get("fde_body_sha256") == FDE_BODY_SHA256,
            "plan FDE size/hash mismatch")
    require(boundary.get("direct_caller") == "0x422ed40" and boundary.get("direct_call_site") == "0x422ee82",
            "plan caller boundary mismatch")
    auth = plan["authorization"]
    require(auth.get("target_execution") == "not_authorized", "target execution must remain not_authorized")
    require(auth.get("execution_approval_required") is True, "execution approval must be required")
    require(auth.get("target_artifact_hydration") == "not_done", "artifact hydration must remain not_done")
    require(auth.get("github_issues_comments_or_prs") == "none", "GitHub actions must remain none")
    require(auth.get("gate_effect") == "none", "gate effect must remain none")
    require(tuple(plan.get("fixture_ids", [])) == FIXTURE_IDS, "plan fixture_ids mismatch")

    require(cases.get("schema") == "re009-exchange-rmp-writer-cases-v1", "wrong cases schema")
    require(cases.get("target_sha256") == TARGET_SHA256, "cases target digest mismatch")
    require(cases.get("status") == "frozen_not_run", "cases status must remain frozen_not_run")
    require(cases.get("executed_count") == 0, "cases executed_count must be 0")
    require(cases.get("not_run_count") == EXPECTED_FIXTURES, "cases not_run_count mismatch")
    case_list = cases.get("cases", [])
    require(len(case_list) == EXPECTED_FIXTURES, "cases must contain exactly 12 fixtures")
    require(tuple(case.get("id") for case in case_list) == FIXTURE_IDS, "case IDs/order mismatch")
    for case in case_list:
        require(case.get("status") == "not_run", f"case not frozen not_run: {case.get('id')}")
        require(isinstance(case.get("question"), str) and case["question"].strip(), f"missing question: {case.get('id')}")
        require(case.get("inputs_to_construct"), f"missing constructed inputs: {case.get('id')}")
        require(case.get("observation_fields"), f"missing observation fields: {case.get('id')}")

    require(records.get("schema") == "re009-exchange-rmp-writer-records-v1", "wrong records schema")
    require(records.get("claim_status") == "unresolved_not_run", "records claim_status must remain unresolved_not_run")
    target = records["target"]
    require(target.get("expected_sha256") == TARGET_SHA256, "records target digest mismatch")
    require(target.get("expected_size_bytes") == TARGET_SIZE, "records target size mismatch")
    require(target.get("available") is False, "records target availability must remain false")
    artifact_obs = records["artifact_observation"]
    require(artifact_obs.get("kind") == "git_lfs_pointer", "records artifact must remain pinned LFS pointer observation")
    require(artifact_obs.get("hydrated") is False, "records hydration must remain false")
    require(artifact_obs.get("target_execution_performed") is False, "records must state no target execution")
    require(artifact_obs.get("lfs_oid_sha256") == TARGET_SHA256, "records LFS oid mismatch")
    summary = records["summary"]
    require(summary.get("total") == EXPECTED_FIXTURES, "records total mismatch")
    require(summary.get("not_run") == EXPECTED_FIXTURES, "records not_run mismatch")
    require(summary.get("passed") == 0 and summary.get("failed") == 0, "records must have zero passed/failed")
    require(summary.get("blocked") == EXPECTED_FIXTURES, "records blocked mismatch")
    require(summary.get("gate_effect") == "none", "records gate_effect must be none")
    record_list = records.get("records", [])
    require(len(record_list) == EXPECTED_FIXTURES, "records must contain exactly 12 entries")
    require(tuple(item.get("id") for item in record_list) == FIXTURE_IDS, "record IDs/order mismatch")
    for item in record_list:
        require(item.get("status") == "not_run", f"record not not_run: {item.get('id')}")
        require(item.get("outputs") == [], f"record has prohibited outputs: {item.get('id')}")
        require(item.get("observations") == [], f"record has prohibited observations: {item.get('id')}")
        require(bool(item.get("blocker")), f"record missing blocker: {item.get('id')}")

    require(census.get("schema") == "re009-exchange-rmp-writer-census-v1", "wrong census schema")
    require(census.get("target_sha256") == TARGET_SHA256, "census target digest mismatch")
    task_queue = census["task_queue"]
    require(task_queue.get("id") == "RE-009" and task_queue.get("priority") == "P1", "census task queue mismatch")
    progress = census["progress_census"]
    require(progress.get("re009_rows_total") == 2270, "census RE-009 row total mismatch")
    require(progress.get("all_rows_total") == 143983, "census all-row total mismatch")
    require(progress.get("re009_rows_0x3c13960") == 0, "census must record zero RE-009 rows naming 0x3c13960")
    require(progress.get("all_rows_0x3c13960") == 0, "census must record zero total rows naming 0x3c13960")
    require(progress.get("re009_rows_rmp") == 429, "census RMP row count mismatch")
    require(progress.get("re009_rows_serializer") == 161, "census serializer row count mismatch")
    require(progress.get("re009_rows_exchange_state") == 0, "census exchange-state row count mismatch")
    require(progress.get("re009_rows_state_export") == 0, "census state-export row count mismatch")
    require(SHA_RE.fullmatch(str(progress.get("source_sha256", ""))) is not None, "census bad progress hash")

    work = census["work_item_census"]
    require(work.get("re009_work_item_dirs_total") == 909, "census work-item total mismatch")
    require(tuple(work.get("re009_dirs_referencing_0x3c13960", [])) == EXPECTED_RE009_REFS,
            "census RE-009 0x3c13960 dir list mismatch")
    require(tuple(work.get("other_queue_dirs_referencing_0x3c13960", [])) == EXPECTED_OTHER_REFS,
            "census other-queue 0x3c13960 dir list mismatch")
    require(work.get("re009_files_referencing_0x3c13960") == 55, "census RE-009 file count mismatch")
    require(work.get("all_queue_files_referencing_0x3c13960") == 94, "census all file count mismatch")
    require(work.get("dirs_with_dedicated_3c13960_packet") == 0, "census dedicated-packet count must be zero")
    require(set(work.get("nearest_items", {})) == {
        "RE-009-abci-state-export-115",
        "RE-009-node115-abci-third-writer-field-copies",
        "RE-009-node115-abci-state-writer-copies",
        "RE-009-state-export-route-115",
        "RE-016-state-writer-115",
        "RE-008-user-value-text-writer-115",
        "RE-009-i3923-abci-rmp-serde-wave12",
    }, "census nearest_items mismatch")

    registered = census["registered_window_census"]
    require(registered.get("main_windows") == 5089, "census main registry count mismatch")
    require(registered.get("shard_files") == 362, "census shard file count mismatch")
    require(registered.get("shard_windows") == 122284, "census shard window count mismatch")
    require(registered.get("registry_overlaps_for_3c13960") == 0, "census must record zero registry overlaps")
    require(registered.get("registered_window_for_3c13960") is False,
            "census must record no registered window for 0x3c13960")
    overlaps = census["overlap_checks"]
    require(overlaps.get("new_packet_path_preexisted") is False, "census must record new packet path")
    require(overlaps.get("open_prs_overlapping_this_packet") == 0, "census records overlap with open PRs")
    require(overlaps.get("open_prs_at_census") == 3, "census open PR count mismatch")
    require(overlaps.get("github_actions_performed") == [], "census records GitHub actions")
    evidence = census.get("evidence_files", [])
    require(len(evidence) == len(EXPECTED_EVIDENCE_PATHS), "census must pin 13 evidence files")
    for item in evidence:
        require(isinstance(item.get("path"), str) and item["path"], "evidence path missing")
        require(SHA_RE.fullmatch(str(item.get("sha256", ""))) is not None, f"bad evidence hash: {item['path']}")
        require(isinstance(item.get("bytes"), int) and item["bytes"] > 0, f"bad evidence size: {item['path']}")

    result = {
        "ok": True,
        "packet": str(packet_dir),
        "manifest_entries": len(manifest),
        "fixtures": EXPECTED_FIXTURES,
        "not_run": EXPECTED_FIXTURES,
        "target_sha256": TARGET_SHA256,
        "target_state": "not_run",
        "execution_authorized": False,
    }
    if repo_root is not None:
        repo_root = repo_root.resolve()
        result.update(verify_repo_evidence(repo_root, census))
        artifact = inspect_artifact(repo_root / TARGET_REL)
        # records.json describes the authoring checkout (an LFS pointer). A checkout that
        # fetched LFS (CI) holds the target ELF instead; inspect_artifact has already
        # authenticated it by size and SHA-256. Neither state runs the target.
        require(artifact.get("kind") in ("git_lfs_pointer", "elf"),
                "artifact state does not match frozen not-run records")
        if artifact["kind"] == "git_lfs_pointer":
            require(artifact.get("sha256") == artifact_obs.get("pointer_sha256")
                    and artifact.get("size_bytes") == artifact_obs.get("size_bytes"),
                    "artifact pointer observation does not match records")
        result["artifact_kind"] = artifact["kind"]
        result["artifact_available"] = artifact["available"]
    else:
        result["repo_evidence_verified"] = False
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, default=Path(__file__).resolve().parent,
                        help="packet directory (default: directory containing this script)")
    parser.add_argument("--repo-root", type=Path, default=None,
                        help="optional repository root for evidence digest and artifact-state checks")
    parser.add_argument("--json", action="store_true", help="emit JSON result")
    args = parser.parse_args(argv)
    packet_dir = args.packet.resolve()
    repo_root = args.repo_root
    if repo_root is None:
        candidate = packet_dir.parents[2] if len(packet_dir.parents) > 2 else None
        if candidate is not None and (candidate / "docs/TASKS.md").is_file():
            repo_root = candidate
    try:
        result = verify_packet(packet_dir, repo_root)
    except VerificationError as exc:
        print(f"verify_packet error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print("verify_packet ok=true "
              f"manifest_entries={result['manifest_entries']} "
              f"fixtures={result['fixtures']} not_run={result['not_run']} "
              f"target_state={result['target_state']} "
              f"execution_authorized={str(result['execution_authorized']).lower()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
