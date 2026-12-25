#!/usr/bin/env python3
"""Offline verifier for the RE-007 node #115 ADL ranking boundary packet.

This verifier never executes target code and never fetches missing artifacts.
It authenticates packet files, enforces the frozen not-run/authorization state,
and validates pinned target identity when the repository root is available.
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
PACKET_FILES = (
    "README.md",
    "cases.json",
    "census.json",
    "checks.txt",
    "plan.json",
    "records.json",
    "verify_packet.py",
)
EXPECTED_FIXTURES = 12
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._/-]+)$")
FIXTURE_IDS = (
    "adl-rank-01-empty-candidate-set",
    "adl-rank-02-single-underwater-opposite-side",
    "adl-rank-03-same-side-exclusion",
    "adl-rank-04-ranked-product-ordering",
    "adl-rank-05-tie-break-user-order",
    "adl-rank-06-zero-equity-boundary",
    "adl-rank-07-deficit-budget-partial-fill",
    "adl-rank-08-deficit-budget-exhausted",
    "adl-rank-09-isolated-position-exclusion",
    "adl-rank-10-notional-overflow-branch",
    "adl-rank-11-residual-account-handoff",
    "adl-rank-12-missing-oracle-panic-location",
)
EXPECTED_446C200_DIRS = (
    "RE-007-node115-dex-registry-clearinghouses-identity",
    "RE-007-node115-liquidation-bole-and-block-lifecycle",
    "RE-007-node115-risk-adl-slice-drop",
    "RE-007-node115-risk-closure",
    "RE-007-node115-risk-function-inventory",
    "RE-007-node115-risk-mapped-inventory",
    "RE-007-node115-risk-ntl-value-readers",
    "RE-007-node115-risk-position-readers",
    "RE-007-node115-risk-upper-cleanup-closure",
)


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

    entries: list[tuple[str, str]] = []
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
        require(
            actual == expected,
            f"manifest digest mismatch for {rel}: expected {expected}, got {actual}",
        )
    return dict(entries)


def inspect_artifact(path: Path) -> dict:
    """Validate an artifact as either the pinned LFS pointer or pinned ELF."""
    if not path.exists():
        return {"available": False, "kind": "absent"}
    require(path.is_file(), f"artifact path is not a regular file: {path}")
    size = path.stat().st_size
    with path.open("rb") as handle:
        head = handle.read(256)

    if head.startswith(b"\x7fELF"):
        digest = sha256_file(path)
        require(
            size == TARGET_SIZE and digest == TARGET_SHA256,
            "ELF artifact rejected: digest/size does not match the pinned node #115 target",
        )
        return {"available": True, "kind": "elf", "sha256": digest, "size_bytes": size}

    try:
        text = path.read_text(encoding="ascii")
    except UnicodeDecodeError as exc:
        raise VerificationError("artifact rejected: neither pinned ELF nor Git LFS pointer") from exc

    lines = text.splitlines()
    require(
        len(lines) == 3
        and lines[0] == "version https://git-lfs.github.com/spec/v1"
        and lines[1].startswith("oid sha256:")
        and lines[2].startswith("size "),
        "artifact rejected: bytes are neither a pinned Git LFS pointer nor the pinned target ELF",
    )
    oid = lines[1].split(":", 1)[1]
    try:
        declared_size = int(lines[2].split(" ", 1)[1])
    except ValueError as exc:
        raise VerificationError("artifact rejected: malformed LFS pointer size") from exc
    require(
        oid == TARGET_SHA256 and declared_size == TARGET_SIZE,
        "Git LFS pointer rejected: oid/size does not match the pinned node #115 target",
    )
    return {
        "available": False,
        "kind": "git_lfs_pointer",
        "sha256": sha256_file(path),
        "size_bytes": size,
        "lfs_oid_sha256": oid,
        "lfs_declared_size_bytes": declared_size,
    }


# Regenerated by `make catalogue` on nearly every merge, or refreshed by the inventory's own packet: pinned as the
# snapshots of the census commit, not as the live files.
INVENTORY = "research/work-items/RE-007-node115-risk-function-inventory"
SNAPSHOT_EVIDENCE_PATHS = ("docs/PROGRESS.md", f"{INVENTORY}/README.md", f"{INVENTORY}/inventory.tsv")
PROGRESS_TERMS = {
    "re007_rows_0x446c200": "446c200",
    "re007_rows_auto_deleveraging": "auto-deleveraging",
    "re007_rows_liquidation": "liquidation",
    "re007_rows_backstop": "backstop",
    "re007_rows_deficit": "deficit",
    "re007_rows_adl_case_insensitive": "adl",
    "re007_rows_rank": "rank",
}
# The gap the packet relies on stays checked against the live docs/PROGRESS.md and byte registry: nothing covers any
# part of the function. Rows of other functions may name it, for example as their caller.
ADL_START, ADL_END = 0x446C200, 0x446C200 + 24065
LIVE_ZERO_COUNTS = ("re007_rows_0x446c200",)
EXTENT_CELL_RE = re.compile(r"\| `0x([0-9a-f]+)\.\.0x([0-9a-f]+)` \|")


def elsewhere(line: str) -> bool:
    """A progress row whose own extent lies wholly outside the ADL function."""
    cells = EXTENT_CELL_RE.findall(line)
    return len(cells) == 1 and not (int(cells[0][0], 16) < ADL_END and ADL_START < int(cells[0][1], 16))


def progress_counts(text: str) -> dict:
    rows = [line for line in text.splitlines() if line.startswith("| [")]
    re007 = [line.lower() for line in rows if "RE-007" in line]
    counts = {"re007_rows_total": len(re007)}
    counts.update({key: sum(term in line for line in re007) for key, term in PROGRESS_TERMS.items()})
    return counts


def snapshot_blob(repo_root: Path, commit: str, rel: str) -> bytes | None:
    """The committed bytes of rel at commit, or None when history is absent (shallow clone)."""
    try:
        done = subprocess.run(["git", "-C", str(repo_root), "cat-file", "blob", f"{commit}:{rel}"],
                              capture_output=True, check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def verify_progress(repo_root: Path, census: dict, snapshot: bytes | None) -> None:
    progress = census["progress_census"]
    if snapshot is not None:
        for key, value in progress_counts(snapshot.decode("utf-8", errors="replace")).items():
            require(progress.get(key) == value,
                    f"progress census mismatch for {key}: {progress.get(key)} != {value}")
    live_text = (repo_root / "docs/PROGRESS.md").read_text(encoding="utf-8", errors="replace")
    live = progress_counts("\n".join(line for line in live_text.splitlines() if not elsewhere(line.lower())))
    for key in LIVE_ZERO_COUNTS:
        require(progress.get(key) == 0 and live[key] == 0,
                f"docs/PROGRESS.md now has {live[key]} rows for {key}; the boundary gap no longer holds")


def verify_inventory(repo_root: Path) -> None:
    """The live risk inventory still maps the function at this extent, by a clearinghouse source Location."""
    lines = (repo_root / INVENTORY / "inventory.tsv").read_text(encoding="utf-8").splitlines()
    rows = [dict(zip(lines[0].split("\t"), line.split("\t"))) for line in lines[1:]]
    cited = [row for row in rows if row.get("start_va") == hex(ADL_START)]
    require(len(cited) == 1 and cited[0].get("end_va") == hex(ADL_END)
            and cited[0].get("status") == "confirmed-location"
            and cited[0].get("evidence", "").startswith("l1/src/clearinghouse/clearinghouse.rs:"),
            "the live risk inventory no longer maps 0x446c200..0x4472001 as confirmed-location")


def verify_no_overlap(windows: list, path: Path) -> None:
    for window in windows:
        require(not (window["start"] < ADL_END and ADL_START < window["end"]),
                f"overlap detected: {window['id']} covers part of 0x446c200 in registered byte windows ({path})")


def verify_repo_evidence(repo_root: Path, census: dict) -> dict:
    evidence_files = census["evidence_files"]
    live_checked = snapshots = snapshots_verified = 0
    progress_snapshot = None
    for item in evidence_files:
        path = repo_root / item["path"]
        require(path.is_file(), f"repo evidence file missing: {item['path']}")
        if item["path"] in SNAPSHOT_EVIDENCE_PATHS:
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
        live_checked += 1
        actual = sha256_file(path)
        require(
            actual == item["sha256"],
            f"repo evidence hash mismatch for {item['path']}: expected {item['sha256']}, got {actual}",
        )
        require(
            path.stat().st_size == item["bytes"],
            f"repo evidence byte size mismatch for {item['path']}",
        )
    require(snapshots == len(SNAPSHOT_EVIDENCE_PATHS), "census must pin every snapshot evidence file")
    verify_progress(repo_root, census, progress_snapshot)
    verify_inventory(repo_root)

    byte_windows = [repo_root / "research/byte-windows.json"]
    shard_dir = repo_root / "research/byte-windows"
    if shard_dir.is_dir():
        byte_windows.extend(sorted(shard_dir.glob("*.json")))
    for path in byte_windows:
        require(path.is_file(), f"registered byte-window file missing: {path}")
        verify_no_overlap(json.loads(path.read_text(encoding="utf-8")).get("windows", []), path)
    return {"evidence_files_checked": live_checked, "snapshot_evidence_files": snapshots,
            "snapshot_evidence_verified": snapshots_verified, "byte_window_files_checked": len(byte_windows)}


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

    require("RE-007" in readme and TARGET_SHA256 in readme, "README must pin RE-007 and target digest")
    require("not_run" in readme and "not_authorized" in readme, "README must state not-run/authorization boundaries")
    require("MANIFEST.sha256" in checks and "mutation" in checks.lower(), "checks.txt must record manifest/mutation controls")

    require(plan.get("schema") == "re007-adl-multiuser-ranking-plan-v1", "wrong plan schema")
    require(plan.get("task_id") == "RE-007", "plan task_id must be RE-007")
    require(plan.get("component_id") == "risk", "plan component_id must be risk")
    require(plan["target"].get("sha256") == TARGET_SHA256, "plan target digest mismatch")
    require(plan["target"].get("size_bytes") == TARGET_SIZE, "plan target size mismatch")
    require(plan["claim_status"].get("target_behavior") == "unresolved_not_run", "plan target behavior must be unresolved_not_run")
    auth = plan["authorization"]
    require(auth.get("target_execution") == "not_authorized", "target execution must remain not_authorized")
    require(auth.get("execution_approval_required") is True, "execution approval must be required")
    require(auth.get("target_artifact_hydration") == "not_done", "artifact hydration must remain not_done")
    require(auth.get("github_issues_comments_or_prs") == "none", "GitHub actions must remain none")
    require(auth.get("gate_effect") == "none", "gate effect must remain none")
    require(tuple(plan.get("fixture_ids", [])) == FIXTURE_IDS, "plan fixture_ids mismatch")

    require(cases.get("schema") == "re007-adl-multiuser-ranking-cases-v1", "wrong cases schema")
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

    require(records.get("schema") == "re007-adl-multiuser-ranking-records-v1", "wrong records schema")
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

    require(census.get("schema") == "re007-adl-multiuser-ranking-census-v1", "wrong census schema")
    require(census.get("target_sha256") == TARGET_SHA256, "census target digest mismatch")
    require(census["task_queue"].get("id") == "RE-007", "census task_queue must be RE-007")
    progress = census["progress_census"]
    require(progress.get("re007_rows_total") == 2163, "census RE-007 row total mismatch")
    require(progress.get("re007_rows_0x446c200") == 0, "census must record zero RE-007 rows naming 0x446c200")
    require(progress.get("re007_rows_auto_deleveraging") == 1, "census auto-deleveraging row count mismatch")
    require(progress.get("re007_rows_liquidation") == 7, "census liquidation row count mismatch")
    require(progress.get("re007_rows_backstop") == 29, "census backstop row count mismatch")
    require(progress.get("re007_rows_deficit") == 3, "census deficit row count mismatch")
    require(progress.get("re007_rows_adl_case_insensitive") == 4, "census ADL row count mismatch")
    require(progress.get("re007_rows_rank") == 5, "census rank row count mismatch")
    require(SHA_RE.fullmatch(str(progress.get("source_sha256", ""))) is not None, "census bad progress hash")

    work = census["work_item_census"]
    require(work.get("re007_work_item_dirs_total") == 359, "census work-item total mismatch")
    require(tuple(work.get("dirs_referencing_0x446c200", [])) == EXPECTED_446C200_DIRS, "census 0x446c200 dir list mismatch")
    require(work.get("files_referencing_0x446c200") == 18, "census 0x446c200 file count mismatch")
    require(work.get("dirs_with_rank_loop") == 0, "census rank-loop count must be zero")
    require(set(work.get("nearest_items", {})) == {
        "RE-007-node115-risk-function-inventory",
        "RE-007-node115-risk-adl-slice-drop",
        "RE-007-node115-liquidation-bole-and-block-lifecycle",
        "RE-007-node115-position-rank",
        "RE-007-node115-risk-rank-collect",
        "RE-007-node115-risk-rank-scan",
    }, "census nearest_items mismatch")

    require(census["registered_window_census"].get("registered_window_for_0x446c200") is False,
            "census must record no registered window for 0x446c200")
    overlaps = census["overlap_checks"]
    require(overlaps.get("new_packet_path_preexisted") is False, "census must record new packet path")
    require(overlaps.get("open_prs_overlapping_this_packet") == 0, "census records overlap with open PRs")
    require(overlaps.get("github_actions_performed") == [], "census records GitHub actions")
    evidence = census.get("evidence_files", [])
    require(len(evidence) == 9, "census must pin 9 evidence files")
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
        repo_checks = verify_repo_evidence(repo_root, census)
        artifact = inspect_artifact(repo_root / TARGET_REL)
        # records.json describes the authoring checkout (an LFS pointer). A checkout that
        # fetched LFS (CI) holds the target ELF instead; inspect_artifact has already
        # authenticated it by size and SHA-256. Neither state runs the target.
        require(
            artifact.get("kind") in ("git_lfs_pointer", "elf"),
            "artifact state does not match frozen not-run records",
        )
        if artifact["kind"] == "git_lfs_pointer":
            require(
                artifact.get("sha256") == artifact_obs.get("pointer_sha256")
                and artifact.get("size_bytes") == artifact_obs.get("size_bytes"),
                "artifact pointer observation does not match records",
            )
        result.update(repo_checks)
        result["artifact_kind"] = artifact["kind"]
        result["artifact_available"] = artifact["available"]
    else:
        result["repo_evidence_verified"] = False

    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--packet",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="packet directory (default: directory containing this script)",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="optional repository root for evidence digest and artifact-state checks",
    )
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
        print(
            "verify_packet ok=true "
            f"manifest_entries={result['manifest_entries']} "
            f"fixtures={result['fixtures']} not_run={result['not_run']} "
            f"target_state={result['target_state']} "
            f"execution_authorized={str(result['execution_authorized']).lower()}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
