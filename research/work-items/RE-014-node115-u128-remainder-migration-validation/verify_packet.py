#!/usr/bin/env python3
"""Offline verifier for the RE-014 node #115 u128 remainder migration packet."""

import argparse
import collections
import hashlib
import json
import re
import sys
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
WORK_ITEM = "RE-014-node115-u128-remainder-migration-validation"
PACKET_FILES = [
    "MANIFEST.sha256",
    "README.md",
    "cases.json",
    "census.json",
    "checks.txt",
    "plan.json",
    "records.json",
    "verify_packet.py",
]
HASHED_FILES = [p for p in PACKET_FILES if p != "MANIFEST.sha256"]
SOURCE_REL_PATHS = [
    "artifacts/node/115/hl-node",
    "docs/COMPONENTS.md",
    "docs/PROGRESS.md",
    "docs/TASKS.md",
    "research/migration.json",
    "research/work-items/RE-002-node115-u128-division-source/README.md",
    "research/work-items/RE-002-node115-umodti3-source-build/README.md",
]
OVERLAP_TOKENS = ["node94-u128", "u128-division", "u128-remainder", "udivti3", "umodti3"]
REQUIRED_CASE_CATEGORIES = [
    "boundary",
    "dividend_less_than_divisor",
    "equal_operands",
    "max_u128",
    "small_values",
    "unit_divisor",
    "wide_dividend",
    "zero_numerator",
]
OLD_ADDRESS = "0x565f7f0..0x565f8b5"
NODE115_WINDOW = "0x63efd70..0x63efe35"
NODE115_FILE_OFFSET = "0x63eed70"
NODE115_SYMBOL = "__umodti3"
NODE115_LENGTH = 197
SIBLING_WINDOW = "0x63efec0..0x63eff7e"
SIBLING_SYMBOL = "__udivti3"
SIBLING_LENGTH = 190
ANCHOR_UMODTI3_SHA = "0c029fe45ea0f0fbf47c2dee9de6e028fd23cd92dffdb312268949365afb6d66"
ANCHOR_UDIVTI3_SHA = "31b7a22eaef9c7b3667009880bd81752561b4f49522c1739b059873fb90a2c25"
PRE_RETIREMENT_COMMIT = "c3b77a8e84c3f2b10db7a2a69b6b66bfddea93d4"
RETIREMENT_COMMIT = "8fd8db680ec4bfef40996e5616bce3d5156d0b86"
HISTORICAL_FILES = {
    "src/node94-u128-remainder/README.md": {
        "git_blob": "54b7e77ef943fcc052ea1d8cb508ff3a0e9794f6",
        "sha256": "741020112d66de68b097309eccdfdfe388fff3ad4c9d50592c51547375321b6b",
        "size": 2027,
    },
    "src/node94-u128-remainder/input_only_driver.rs": {
        "git_blob": "b26dde630dcd734dcfcfcb923562235099cc1500",
        "sha256": "2b61af32482b6ea6c3c7f358c5366ec9a14565d1364e42d9d07a667885219395",
        "size": 1132,
    },
    "src/node94-u128-remainder/lib.rs": {
        "git_blob": "07a97c5262c90eac3a1e64f2032f46e31913a966",
        "sha256": "3646981ca7eb1a1cac4ebca77d26b035dc58ca49cb3a88e8d2263f64fc353b3c",
        "size": 1528,
    },
    "src/node94-u128-remainder/unit-vectors.tsv": {
        "git_blob": "a9d5de53b88b45df0d8a95994a25085d26d2122b",
        "sha256": "8331af3b177680a02da0bea4da6681bade4c6c94c0e620846dc714a2092cec89",
        "size": 1400,
    },
}
REQUIRED_MISMATCH_KINDS = [
    "activation_state",
    "active_reference_packet",
    "address_range",
    "compiler_release",
    "target_artifact",
]
EXPECTED_AUTH_PREFIXES = {
    "captured_target_execution": ("not-run",),
    "live_network": ("not-run",),
    "signing_chain_money": ("not-run", "none"),
    "issue_pr_comments_reviews_merge_deploy": ("none",),
    "publishing": ("none",),
}


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    return sha256_bytes(path.read_bytes())


def sha256_text(text):
    return sha256_bytes(text.encode("utf-8"))


def read_lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def build_census(repo_root):
    repo = Path(repo_root).resolve()
    source_hashes = {}
    digest_files = []
    for rel in SOURCE_REL_PATHS:
        p = repo / rel
        data = p.read_bytes()
        text = data.decode("utf-8")
        source_hashes[rel] = {
            "sha256": sha256_bytes(data),
            "size": len(data),
            "lines": len(text.splitlines()),
        }
        if TARGET_SHA256 in text:
            digest_files.append(rel)

    artifact_path = repo / "artifacts" / "node" / "115" / "hl-node"
    artifact_data = artifact_path.read_bytes()
    artifact_text = artifact_data.decode("utf-8")
    pointer_lines = artifact_text.splitlines()
    first = pointer_lines[0] if pointer_lines else ""
    version = first.split(" ", 1)[1] if first.startswith("version ") else first
    oid = pointer_lines[1].split(":", 1)[1] if len(pointer_lines) > 1 and ":" in pointer_lines[1] else ""
    declared_size = int(pointer_lines[2].split(" ", 1)[1]) if len(pointer_lines) > 2 else -1
    is_pointer = version == "https://git-lfs.github.com/spec/v1"
    artifact = {
        "path": "artifacts/node/115/hl-node",
        "size": len(artifact_data),
        "sha256": sha256_bytes(artifact_data),
        "is_lfs_pointer": is_pointer,
        "pointer_version": version,
        "declared_oid_sha256": oid,
        "declared_size": declared_size,
        "target_bytes_present": not is_pointer,
    }

    tasks_rows = []
    for i, line in enumerate(read_lines(repo / "docs" / "TASKS.md"), 1):
        if "| RE-014 |" in line:
            tasks_rows.append({"line": i, "line_sha256": sha256_text(line), "text": line})

    comp_paths = []
    for line in read_lines(repo / "docs" / "COMPONENTS.md"):
        if line.startswith("- Implementation paths:"):
            comp_paths = re.findall(r"`([^`]+)`", line)
            break
    components = {
        "implementation_paths_count": len(comp_paths),
        "node115_u128_binary64_in_implementation_paths": "src/node115-u128-binary64" in comp_paths,
        "retired_node94_u128_paths_in_implementation_paths": sorted(
            p for p in comp_paths if "node94-u128" in p
        ),
    }

    progress = read_lines(repo / "docs" / "PROGRESS.md")
    id_counts = collections.Counter()
    re14_lines = []
    anchor_rows = []
    for i, line in enumerate(progress, 1):
        m = re.search(r"\.\./research/work-items/(RE-014[^/)]+)/", line)
        if m:
            id_counts[m.group(1)] += 1
            re14_lines.append(line)
        if NODE115_WINDOW in line or SIBLING_WINDOW in line:
            symbol = NODE115_SYMBOL if NODE115_WINDOW in line else SIBLING_SYMBOL
            anchor_rows.append(
                {"line": i, "symbol": symbol, "line_sha256": sha256_text(line), "text": line}
            )
    keyword_line_counts = {
        tok: sum(1 for line in re14_lines if tok in line.lower()) for tok in OVERLAP_TOKENS
    }
    gap_id_counts = {
        tok: sorted(item_id for item_id in id_counts if tok in item_id.lower())
        for tok in OVERLAP_TOKENS
    }

    wid_root = repo / "research" / "work-items"
    work_dirs = sorted(p.name for p in sorted(wid_root.iterdir()) if p.is_dir())
    other_re14 = [
        name for name in work_dirs if name.startswith("RE-014-") and name != WORK_ITEM
    ]
    matching_dirs = [
        name
        for name in other_re14
        if any(tok in name.lower() for tok in OVERLAP_TOKENS)
    ]
    matching_files = []
    files_scanned = 0
    for name in other_re14:
        for p in sorted((wid_root / name).rglob("*")):
            if not p.is_file():
                continue
            files_scanned += 1
            text = p.read_text(encoding="utf-8", errors="ignore").lower()
            if any(tok in text for tok in OVERLAP_TOKENS):
                matching_files.append(str(p.relative_to(repo)))
    work_items = {
        "existing_re014_work_item_dirs_excluding_self": len(other_re14),
        "existing_re014_dirs_matching_overlap_tokens": matching_dirs,
        "existing_re014_files_scanned": files_scanned,
        "existing_re014_files_matching_overlap_tokens": matching_files,
    }

    migration_raw = json.loads((repo / "research" / "migration.json").read_text(encoding="utf-8"))
    migration = {
        "path": "research/migration.json",
        "sha256": sha256_file(repo / "research" / "migration.json"),
        "target": migration_raw["target"],
        "target_sha256": migration_raw["target_sha256"],
        "source_commit": migration_raw["source_commit"],
        "historical_source_commit": migration_raw["historical_source_commit"],
        "policy": migration_raw["policy"],
        "unmatched_migration_candidates": migration_raw["unmatched_migration_candidates"],
        "selected_candidate": "u128-remainder",
        "selected_candidate_unmatched": "u128-remainder"
        in migration_raw["unmatched_migration_candidates"],
        "sibling_candidate_out_of_scope": "u128-division",
        "retired_tracked_paths": migration_raw["retired_tracked_paths"],
        "remaining_rust_components": migration_raw["remaining_rust_components"],
        "migrated_components_count": len(migration_raw["migrated_components"]),
        "closed_out_of_scope_prs_count": len(migration_raw["closed_out_of_scope_prs"]),
        "migrated_pull_requests_count": len(migration_raw["migrated_pull_requests"]),
        "additional_retained_packet_migrations_count": len(
            migration_raw["additional_retained_packet_migrations"]
        ),
    }

    fs_checks = {
        "retired_node94_u128_remainder_present": (repo / "src" / "node94-u128-remainder").exists(),
        "retired_node94_u128_division_present": (repo / "src" / "node94-u128-division").exists(),
        "node115_u128_binary64_present": (repo / "src" / "node115-u128-binary64").is_dir(),
        "node115_u128_remainder_present": (repo / "src" / "node115-u128-remainder").exists(),
        "retired_u128_remainder_work_item_present": (
            repo / "research" / "work-items" / "RE-004-u128-remainder-94"
        ).exists(),
        "anchor_umodti3_work_item_present": (
            repo / "research" / "work-items" / "RE-002-node115-umodti3-source-build"
        ).is_dir(),
        "anchor_udivti3_work_item_present": (
            repo / "research" / "work-items" / "RE-002-node115-u128-division-source"
        ).is_dir(),
    }

    return {
        "schema": "cairn-hyperliquid-re014-u128-remainder-migration-census-v1",
        "work_item": WORK_ITEM,
        "target": {
            "release": 115,
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
            "platform": "linux-x86-64",
        },
        "source_files": source_hashes,
        "files_containing_target_sha256": sorted(digest_files),
        "artifact": artifact,
        "tasks_re014_rows": tasks_rows,
        "components": components,
        "progress_re014": {
            "row_count": len(re14_lines),
            "unique_work_item_ids": len(id_counts),
            "unique_work_item_ids_sorted": sorted(id_counts),
            "keyword_line_counts": keyword_line_counts,
            "zero_keyword_tokens": sorted(
                tok for tok, count in keyword_line_counts.items() if count == 0
            ),
            "token_work_item_ids": gap_id_counts,
            "selected_anchor_rows": anchor_rows,
        },
        "work_items": work_items,
        "migration": migration,
        "filesystem_checks": fs_checks,
    }


def check_manifest(packet_dir, failures):
    manifest = packet_dir / "MANIFEST.sha256"
    if not manifest.is_file():
        failures.append("missing MANIFEST.sha256")
        return []
    entries = []
    seen = set()
    for lineno, line in enumerate(read_lines(manifest), 1):
        if not line.strip():
            continue
        m = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if not m:
            failures.append("malformed manifest line %d" % lineno)
            continue
        digest, name = m.groups()
        if name in seen:
            failures.append("duplicate manifest entry: %s" % name)
        seen.add(name)
        p = packet_dir / name
        if not p.is_file():
            failures.append("manifest file missing: %s" % name)
        elif sha256_file(p) != digest:
            failures.append("manifest digest mismatch: %s" % name)
        entries.append(name)
    if sorted(seen) != sorted(HASHED_FILES):
        failures.append(
            "manifest file set mismatch: expected %s got %s"
            % (sorted(HASHED_FILES), sorted(seen))
        )
    return entries


def check_payload(packet_dir, failures):
    try:
        plan = json.loads((packet_dir / "plan.json").read_text(encoding="utf-8"))
        records = json.loads((packet_dir / "records.json").read_text(encoding="utf-8"))
        census = json.loads((packet_dir / "census.json").read_text(encoding="utf-8"))
        cases = json.loads((packet_dir / "cases.json").read_text(encoding="utf-8"))
    except Exception as exc:
        failures.append("invalid JSON payload: %r" % (exc,))
        return

    if plan.get("work_item") != WORK_ITEM:
        failures.append("plan work_item mismatch")
    if plan.get("task") != "RE-014":
        failures.append("plan task mismatch")
    target = plan.get("target", {})
    if target.get("sha256") != TARGET_SHA256 or target.get("size") != TARGET_SIZE:
        failures.append("plan target identity mismatch")
    if plan.get("no_production_keys") is not True:
        failures.append("plan must forbid production keys")
    if plan.get("no_gate") is not True:
        failures.append("plan must keep no_gate true")

    selected = plan.get("selected_candidate", {})
    if selected.get("migration_name") != "u128-remainder":
        failures.append("selected migration candidate mismatch")
    if selected.get("historical_files") != HISTORICAL_FILES:
        failures.append("historical blob pins in plan mismatch")
    if selected.get("historical_pre_retirement_commit") != PRE_RETIREMENT_COMMIT:
        failures.append("pre-retirement commit mismatch")
    if selected.get("retirement_commit") != RETIREMENT_COMMIT:
        failures.append("retirement commit mismatch")
    if selected.get("old_address") != OLD_ADDRESS:
        failures.append("historical old address mismatch")
    if selected.get("old_address_inherited") is not False:
        failures.append("old address must not be inherited")
    if selected.get("active_tree_present") is not False:
        failures.append("retired candidate must be absent from active tree")
    if selected.get("source_component_activated") is not False:
        failures.append("source component must not be activated")
    coord = selected.get("node115_target_coordinate", {})
    if (
        coord.get("symbol") != NODE115_SYMBOL
        or coord.get("window") != NODE115_WINDOW
        or coord.get("file_offset") != NODE115_FILE_OFFSET
        or coord.get("length") != NODE115_LENGTH
    ):
        failures.append("node115 target coordinate mismatch")
    sibling = selected.get("sibling_candidate_out_of_scope", {})
    if (
        sibling.get("migration_name") != "u128-division"
        or sibling.get("symbol") != SIBLING_SYMBOL
        or sibling.get("window") != SIBLING_WINDOW
        or sibling.get("length") != SIBLING_LENGTH
    ):
        failures.append("sibling u128-division boundary mismatch")
    anchors = {a.get("id"): a for a in plan.get("reused_anchors", [])}
    if anchors.get("RE-002-node115-umodti3-source-build", {}).get("readme_sha256") != ANCHOR_UMODTI3_SHA:
        failures.append("__umodti3 anchor pin mismatch")
    if anchors.get("RE-002-node115-u128-division-source", {}).get("readme_sha256") != ANCHOR_UDIVTI3_SHA:
        failures.append("__udivti3 anchor pin mismatch")

    phases = plan.get("phases", [])
    phase_status = {}
    for phase in phases:
        status = phase.get("status")
        phase_status[phase.get("id")] = status
        if status not in ("complete", "blocked", "not-run"):
            failures.append("unexpected phase status: %r" % (status,))
        if status == "complete" and phase.get("requires_target_bytes"):
            failures.append("target-byte phase marked complete without bytes")
    expected_phases = {
        "phase0": "complete",
        "phase0-target-availability": "blocked",
        "phase1": "not-run",
        "phase2": "not-run",
        "phase3": "complete",
        "phase4": "not-run",
    }
    for pid, status in expected_phases.items():
        if phase_status.get(pid) != status:
            failures.append("phase %s must be %s" % (pid, status))
    if plan.get("target_execution") != "not-run":
        failures.append("target_execution must be not-run")
    if plan.get("target_bytes_read") is not False:
        failures.append("plan target_bytes_read must be false")
    if plan.get("network") != "not-run":
        failures.append("network must be not-run")
    auth = plan.get("authorization", {})
    for key, prefixes in EXPECTED_AUTH_PREFIXES.items():
        if not str(auth.get(key, "")).startswith(prefixes):
            failures.append("authorization %s must be not-run/none" % key)
    if "no_duplicate_overlap" not in plan.get("method_inputs", {}):
        failures.append("plan missing no_duplicate_overlap boundary")
    mismatch_policy = plan.get("mismatch_policy", {})
    if mismatch_policy.get("do_not_inherit_old_address") is not True:
        failures.append("plan must forbid old address inheritance")
    if mismatch_policy.get("preserve_historical_address") != OLD_ADDRESS:
        failures.append("plan must preserve historical address")

    for key in (
        "target_executed",
        "target_bytes_read",
        "network_used",
        "signing_or_chain_action",
        "production_keys_used",
        "issue_pr_comment_review_merge_deploy",
        "gate_advanced",
    ):
        if records.get(key) is not False:
            failures.append("records %s must be false" % key)
    if records.get("work_item") != WORK_ITEM:
        failures.append("records work_item mismatch")
    availability = records.get("artifact_availability", {})
    if availability.get("status") != "blocked":
        failures.append("records artifact availability must be blocked")
    if availability.get("target_bytes_present") is not False:
        failures.append("records target_bytes_present must be false")
    if availability.get("is_lfs_pointer") is not True:
        failures.append("records artifact must record LFS pointer")
    if availability.get("declared_oid_sha256") != TARGET_SHA256:
        failures.append("records LFS declared digest mismatch")
    if availability.get("declared_size") != TARGET_SIZE:
        failures.append("records LFS declared size mismatch")
    if availability.get("observed_size") != 134 or availability.get("observed_sha256") != (
        "ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e"
    ):
        failures.append("records LFS pointer observed identity mismatch")
    historical = records.get("historical_source", {})
    if historical.get("files") != HISTORICAL_FILES:
        failures.append("historical blob pins in records mismatch")
    if historical.get("historical_pre_retirement_commit") != PRE_RETIREMENT_COMMIT:
        failures.append("records pre-retirement commit mismatch")
    if historical.get("retirement_commit") != RETIREMENT_COMMIT:
        failures.append("records retirement commit mismatch")
    decision = records.get("migration_decision", {})
    if decision.get("selected_candidate") != "u128-remainder":
        failures.append("records selected candidate mismatch")
    if decision.get("source_component_activated") is not False:
        failures.append("records source component activation must be false")
    if decision.get("old_address_inherited") is not False:
        failures.append("records old address inheritance must be false")
    if decision.get("old_address") != OLD_ADDRESS:
        failures.append("records old address mismatch")
    dcoord = decision.get("node115_target_coordinate", {})
    if (
        dcoord.get("symbol") != NODE115_SYMBOL
        or dcoord.get("window") != NODE115_WINDOW
        or dcoord.get("file_offset") != NODE115_FILE_OFFSET
        or dcoord.get("length") != NODE115_LENGTH
    ):
        failures.append("records node115 target coordinate mismatch")
    kinds = sorted(m.get("kind") for m in records.get("mismatches", []))
    if kinds != REQUIRED_MISMATCH_KINDS:
        failures.append("records mismatch kinds mismatch: %r" % (kinds,))

    if census.get("work_item") != WORK_ITEM:
        failures.append("census work_item mismatch")
    ctarget = census.get("target", {})
    if ctarget.get("sha256") != TARGET_SHA256 or ctarget.get("size") != TARGET_SIZE:
        failures.append("census target identity mismatch")
    cartifact = census.get("artifact", {})
    if (
        cartifact.get("is_lfs_pointer") is not True
        or cartifact.get("target_bytes_present") is not False
        or cartifact.get("declared_oid_sha256") != TARGET_SHA256
        or cartifact.get("declared_size") != TARGET_SIZE
        or cartifact.get("size") != 134
    ):
        failures.append("census LFS pointer block mismatch")
    task_rows = census.get("tasks_re014_rows", [])
    if len(task_rows) != 1 or task_rows[0].get("line") != 30:
        failures.append("census RE-014 task row mismatch")
    elif "preserve mismatches and do not inherit old addresses" not in task_rows[0].get("text", ""):
        failures.append("census RE-014 task text mismatch")
    migration = census.get("migration", {})
    if migration.get("target_sha256") != TARGET_SHA256:
        failures.append("census migration target mismatch")
    if migration.get("selected_candidate_unmatched") is not True:
        failures.append("census selected candidate must be unmatched")
    if migration.get("historical_source_commit") != "2c75904241b9165693d40dea8b0d0d340f8e22b3":
        failures.append("census migration historical source commit mismatch")
    if sorted(migration.get("unmatched_migration_candidates", [])) != [
        "u128-division",
        "u128-remainder",
    ]:
        failures.append("census migration unmatched candidates mismatch")
    components = census.get("components", {})
    if (
        components.get("implementation_paths_count") != 52
        or components.get("node115_u128_binary64_in_implementation_paths") is not True
        or components.get("retired_node94_u128_paths_in_implementation_paths") != []
    ):
        failures.append("census components path boundary mismatch")
    progress = census.get("progress_re014", {})
    if (
        progress.get("row_count") != 1
        or progress.get("unique_work_item_ids") != 1
        or len(progress.get("selected_anchor_rows", [])) != 2
    ):
        failures.append("census RE-014 progress/anchors mismatch")
    for tok in OVERLAP_TOKENS:
        if progress.get("keyword_line_counts", {}).get(tok) != 0:
            failures.append("census RE-014 progress overlap token nonzero: %s" % tok)
    work_items = census.get("work_items", {})
    if (
        work_items.get("existing_re014_work_item_dirs_excluding_self") != 51
        or work_items.get("existing_re014_dirs_matching_overlap_tokens") != []
        or work_items.get("existing_re014_files_matching_overlap_tokens") != []
        or work_items.get("existing_re014_files_scanned") != 692
    ):
        failures.append("census RE-014 work-item non-overlap mismatch")
    fs_checks = census.get("filesystem_checks", {})
    expected_fs = {
        "retired_node94_u128_remainder_present": False,
        "retired_node94_u128_division_present": False,
        "node115_u128_binary64_present": True,
        "node115_u128_remainder_present": False,
        "retired_u128_remainder_work_item_present": False,
        "anchor_umodti3_work_item_present": True,
        "anchor_udivti3_work_item_present": True,
    }
    if fs_checks != expected_fs:
        failures.append("census filesystem boundary mismatch")
    source_files = census.get("source_files", {})
    if source_files.get("research/work-items/RE-002-node115-umodti3-source-build/README.md", {}).get("sha256") != ANCHOR_UMODTI3_SHA:
        failures.append("census __umodti3 anchor hash mismatch")
    if source_files.get("research/work-items/RE-002-node115-u128-division-source/README.md", {}).get("sha256") != ANCHOR_UDIVTI3_SHA:
        failures.append("census __udivti3 anchor hash mismatch")

    if TARGET_SHA256 not in (packet_dir / "README.md").read_text(encoding="utf-8"):
        failures.append("README missing target sha256")
    if TARGET_SHA256 not in (packet_dir / "checks.txt").read_text(encoding="utf-8"):
        failures.append("checks.txt missing target sha256")
    if WORK_ITEM not in (packet_dir / "README.md").read_text(encoding="utf-8"):
        failures.append("README missing work item")

    if cases.get("work_item") != WORK_ITEM:
        failures.append("cases work_item mismatch")
    if cases.get("no_production_keys") is not True:
        failures.append("cases must forbid production keys")
    if cases.get("production_keys_used") is not False:
        failures.append("cases production_keys_used must be false")
    case_rows = cases.get("cases", [])
    if len(case_rows) != 18:
        failures.append("cases must freeze exactly 18 cases")
    seen_ids = set()
    seen_categories = set()
    historical_count = 0
    independent_count = 0
    hex32 = re.compile(r"^[0-9a-f]{32}$")
    for case in case_rows:
        cid = case.get("id")
        if not cid or cid in seen_ids:
            failures.append("duplicate or missing case id: %r" % (cid,))
        seen_ids.add(cid)
        if case.get("expected") != "not-run":
            failures.append("case %s expected must be not-run" % cid)
        if case.get("observation") != "not-run":
            failures.append("case %s observation must be not-run" % cid)
        if case.get("classification") != "pending-phase1":
            failures.append("case %s classification must be pending-phase1" % cid)
        seen_categories.add(case.get("category"))
        n_hex = case.get("n_hex", "")
        d_hex = case.get("d_hex", "")
        r_hex = case.get("frozen_remainder_hex", "")
        if not (hex32.match(n_hex) and hex32.match(d_hex) and hex32.match(r_hex)):
            failures.append("case %s has non-32-hex operand/remainder" % cid)
            continue
        n = int(n_hex, 16)
        d = int(d_hex, 16)
        if d == 0:
            failures.append("case %s divisor must be nonzero" % cid)
            continue
        if n % d != int(r_hex, 16):
            failures.append("case %s frozen value-rule mismatch" % cid)
        source = case.get("source")
        if source == "retired src/node94-u128-remainder/unit-vectors.tsv@c3b77a8e":
            historical_count += 1
            if case.get("historical_vector_expected_hex") != r_hex:
                failures.append("case %s historical vector expectation mismatch" % cid)
        elif source == "independent-offline-oracle":
            independent_count += 1
        else:
            failures.append("case %s has unexpected source" % cid)
    for cat in REQUIRED_CASE_CATEGORIES:
        if cat not in seen_categories:
            failures.append("cases missing category: %s" % cat)
    if historical_count != 13 or independent_count != 5:
        failures.append("cases must contain 13 historical and 5 independent cases")

    for p in sorted(packet_dir.iterdir()):
        if not p.is_file():
            continue
        data = p.read_bytes()
        if b"\x00" in data:
            failures.append("NUL byte in text packet file: %s" % p.name)
        if b"\x7fELF" in data:
            failures.append("ELF-like bytes in packet file: %s" % p.name)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--packet-dir", default=str(Path(__file__).resolve().parent))
    ap.add_argument("--repo", help="repository root for census reproduction")
    ap.add_argument("--emit-census", help="write census JSON for --repo to this path and exit")
    args = ap.parse_args(argv)
    packet_dir = Path(args.packet_dir).resolve()
    if args.emit_census:
        if not args.repo:
            print("--emit-census requires --repo", file=sys.stderr)
            return 2
        census = build_census(args.repo)
        Path(args.emit_census).write_text(
            json.dumps(census, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print("wrote %s sha256=%s" % (args.emit_census, sha256_file(Path(args.emit_census))))
        return 0

    failures = []
    manifest_entries = check_manifest(packet_dir, failures)
    check_payload(packet_dir, failures)
    if args.repo:
        try:
            expected = build_census(args.repo)
            actual = json.loads((packet_dir / "census.json").read_text(encoding="utf-8"))
            if expected != actual:
                failures.append("census.json does not match pinned repo files")
        except Exception as exc:
            failures.append("census reproduction error: %r" % (exc,))
    summary = {
        "ok": not failures,
        "packet_dir": str(packet_dir),
        "manifest_entries": len(manifest_entries),
        "repo_census_checked": bool(args.repo),
        "failures": failures,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
