#!/usr/bin/env python3
"""Offline verifier for the corrected RE-006 direct 0x5901dd0 packet.

Checks manifest digests, artifact provenance boundaries, verbatim f105 bundle,
f105 fixture/mutation claims, stale-premise removal, overlap/open-PR audit
facts and single-shipping-PR authorization limits. No target executable is run
and no network access is performed.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
FDE_SHA = "69712a6423044cdfd8b9a5ddf17ffa1a7c6346381471234df8aa587d04e4b2c6"
POINTER_SHA = "ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e"
POINTER_BLOB = "0042be9e3e16833a50e59624814a81c78dffb865"
SHARED_PATH = "/opt/cairn-fleet/workspace/proj_002/i084/evidence/hl-node"
LOCAL_PATH = "/Users/stacc/cairn/cairn/proj_002/i111/evidence/hl-node"
F105_MANIFEST_SHA = "29f83fcb12a9d4818f3582f895ce78a704cb739081f9bf32b076454207dd5cbe"
UPSTREAM_MAIN_SHA = "89a700c0debf20b7fa852a320c44a0d17b849f9b"
OPEN_PR_NUMBERS = [12358, 12607, 12843, 12846, 12886, 13012, 13018]
F105_FILES = {
    "README.md": "846ffd6d6e7faefc30b93a5500057106172dbab22fe240915fb140de90b129ed",
    "fixtures.json": "375bca7b61f817faab1a8a3e181e848c4ce42b5b1daa6866f3d50cb928a59e16",
    "records.json": "305cc958e4779f167014df6625dd8807a061293a6b4c2da7c48bca932c7cf0a3",
    "direct.log": "461c677b88f81ce77da59cd2f630506caa68177663c3903964b11a83d01a93f9",
    "run.py": "2028ecb52d60ab8f7db72b32fe66d9904d9e1987d73aa1d1f9db229d9d3e7de3",
}
FIXTURE_IDS = [
    "F01_gtc_bid_empty_rest",
    "F02_gtc_ask_empty_rest",
    "F03_alo_noncross_bid_rest",
    "F04_alo_cross_bid_reject",
    "F05_ioc_noncross_bid_reject",
    "F06_frontend_market_partial",
    "F07_liquidation_market_full",
    "F08_gtc_partial_fill_rest",
    "F09_gtc_full_fill_price_improvement",
    "F10_gtc_sweep_two_levels_rest",
]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_manifest(path):
    entries = {}
    for raw in path.read_text().splitlines():
        if not raw.strip():
            continue
        m = re.fullmatch(r"([0-9a-f]{64})  (.+)", raw)
        if not m:
            raise ValueError("malformed manifest line: %r" % raw)
        digest, rel = m.groups()
        if rel.startswith("/") or ".." in Path(rel).parts:
            raise ValueError("unsafe manifest path: %r" % rel)
        if rel in entries:
            raise ValueError("duplicate manifest path: %r" % rel)
        entries[rel] = digest
    return entries


def verify_manifest(root, manifest_path, allow_extra=False):
    failures = []
    entries = parse_manifest(manifest_path)
    listed = set(entries)
    for rel, digest in entries.items():
        fp = root / rel
        if not fp.is_file():
            failures.append("missing manifest file %s" % rel)
            continue
        actual = sha256_file(fp)
        if actual != digest:
            failures.append("manifest digest mismatch %s: %s != %s" % (rel, actual, digest))
    if not allow_extra:
        actual_files = {
            str(p.relative_to(root))
            for p in sorted(root.rglob("*"))
            if p.is_file() and p != manifest_path
            and "__pycache__" not in p.parts
            and p.suffix not in (".pyc", ".pyo")
        }
        extra = sorted(actual_files - listed)
        if extra:
            failures.append("unlisted packet files: %s" % ", ".join(extra))
    return failures, entries


def verify_packet(root_arg=None):
    root = Path(root_arg).resolve() if root_arg else Path(__file__).resolve().parent
    failures = []

    def check(cond, message):
        if not cond:
            failures.append(message)

    manifest = root / "MANIFEST.sha256"
    if not manifest.is_file():
        return {"ok": False, "failures": ["missing root MANIFEST.sha256"]}
    try:
        mfails, entries = verify_manifest(root, manifest)
        failures.extend(mfails)
    except Exception as exc:
        return {"ok": False, "failures": ["root manifest error: %s" % exc]}

    check(not (root / "artifact").exists(), "tracked/on-disk artifact/ directory must not exist")
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.stat().st_size > 0:
            with open(p, "rb") as fh:
                head = fh.read(4)
            if head == b"\x7fELF":
                failures.append("ELF payload present in packet: %s" % p.relative_to(root))

    readme = (root / "README.md").read_text()
    rl = readme.lower().replace("\n", " ")
    check("artifact-availability correction complete" in rl, "README missing corrected status")
    check("superseded" in rl, "README missing superseded-premise statement")
    check("**failed closed at phase 0**" not in rl, "README still has stale FAILED CLOSED status")
    check("## phase 0 — artifact recovery (failed)" not in rl, "README still has stale failed Phase 0 heading")
    for needle in (TARGET_SHA, str(TARGET_SIZE), SHARED_PATH, LOCAL_PATH,
                   "not-run", "not-authorized", "no keys/signing/chain/money"):
        check(needle.lower() in rl, "README missing required boundary/provenance token: %s" % needle)
    check("github issue" in rl and "comment" in rl, "README missing no-GitHub-issue/comment boundary")
    check("overlap and open-pr audit" in rl, "README missing overlap/open-PR audit")
    check(UPSTREAM_MAIN_SHA in readme, "README missing audited upstream main SHA")
    check("7 open prs" in rl, "README missing open PR census count")
    check("0 changed files" in rl, "README missing open PR file-overlap result")
    check("one evidence-backed pr" in rl, "README missing single-shipping-PR authorization boundary")

    rec_path = root / "records.json"
    try:
        rec = json.loads(rec_path.read_text())
    except Exception as exc:
        failures.append("records.json parse error: %s" % exc)
        rec = {}
    check(rec.get("status") == "artifact-availability-corrected", "records status not corrected")
    check(rec.get("work_item") == "RE-006-node115-book-insert-order-direct-115", "records work_item mismatch")
    t = rec.get("target", {})
    check(t.get("sha256") == TARGET_SHA, "records target sha mismatch")
    check(t.get("size") == TARGET_SIZE, "records target size mismatch")
    check(t.get("insertion_fde") == "0x5901dd0", "records insertion FDE mismatch")
    check(t.get("insertion_fde_size") == 16153, "records FDE size mismatch")
    check(t.get("insertion_fde_sha256") == FDE_SHA, "records FDE hash mismatch")
    check(t.get("pinned_caller") == "0x58fc770" and t.get("pinned_call_site") == "0x58fcdce", "records caller mismatch")
    pt = rec.get("pinned_tree", {})
    check(pt.get("in_tree_pointer_sha256") == POINTER_SHA, "pointer sha mismatch")
    check(pt.get("in_tree_pointer_git_blob_sha1") == POINTER_BLOB, "pointer blob mismatch")
    check(pt.get("in_tree_artifact_size") == 134, "pointer size mismatch")

    prov = rec.get("artifact_provenance", {})
    ro = prov.get("recovered_object", {})
    check(prov.get("availability") == "available-hash-verified", "availability not available-hash-verified")
    check(prov.get("previous_fail_closed_superseded") is True, "previous fail-closed not marked superseded")
    check(ro.get("sha256") == TARGET_SHA and ro.get("size") == TARGET_SIZE, "recovered object identity mismatch")
    check(ro.get("shared_store_path") == SHARED_PATH, "shared store path mismatch")
    check(ro.get("shared_store_sha256_verified") is True, "shared store not marked verified")
    check(ro.get("local_copy_path") == LOCAL_PATH, "local copy path mismatch")
    check(ro.get("local_copy_sha256_verified") is True, "local copy not marked verified")
    check(ro.get("artifact_committed_to_packet") is False, "binary must not be committed")
    check(ro.get("substitute_binary_used") is False, "substitute binary must not be used")
    check(rec.get("recovery_blockers") == [], "recovery_blockers must be cleared/superseded")

    f105 = root / "f105"
    f105_manifest = f105 / "MANIFEST.sha256"
    if not f105_manifest.is_file():
        failures.append("missing f105/MANIFEST.sha256")
    else:
        check(sha256_file(f105_manifest) == F105_MANIFEST_SHA, "f105 manifest digest mismatch")
        try:
            f5fails, f5entries = verify_manifest(f105, f105_manifest)
            failures.extend("f105: " + x for x in f5fails)
            check(f5entries == F105_FILES, "f105 manifest entries differ from pinned map")
        except Exception as exc:
            failures.append("f105 manifest error: %s" % exc)
    bundle = rec.get("offline_evidence_bundle", {})
    check(bundle.get("manifest_sha256") == F105_MANIFEST_SHA, "records f105 manifest sha mismatch")
    check(bundle.get("manifest_entries") == 5, "records f105 manifest_entries mismatch")
    check(bundle.get("files") == F105_FILES, "records f105 files map mismatch")

    try:
        f105_rec = json.loads((f105 / "records.json").read_text())
    except Exception as exc:
        failures.append("f105 records parse error: %s" % exc)
        f105_rec = {}
    check(f105_rec.get("target", {}).get("sha256") == TARGET_SHA, "f105 target sha mismatch")
    check(f105_rec.get("target", {}).get("bytes") == TARGET_SIZE, "f105 target size mismatch")
    check(f105_rec.get("target", {}).get("fde") == ["0x5901dd0", "0x5905ce9"], "f105 FDE mismatch")
    check(f105_rec.get("target", {}).get("fde_sha256") == FDE_SHA, "f105 FDE sha mismatch")
    check(f105_rec.get("target", {}).get("entry") == "0x5901dd0", "f105 entry mismatch")
    check(f105_rec.get("instructions") == 248133, "f105 instruction count mismatch")
    f105_fixtures = f105_rec.get("fixtures", [])
    check([f.get("id") for f in f105_fixtures] == FIXTURE_IDS, "f105 fixture IDs mismatch")
    check(len(f105_fixtures) == 10, "f105 fixture count mismatch")
    rejected = [f["id"] for f in f105_fixtures if f.get("reply", "").startswith("error")]
    accepted = [f["id"] for f in f105_fixtures if f.get("reply", "").startswith("ok")]
    check(accepted == [i for i in FIXTURE_IDS if i not in rejected], "f105 reply classification mismatch")
    check(len(rejected) == 2 and len(accepted) == 8, "f105 accepted/rejected count mismatch")
    for f in f105_fixtures:
        eq = f.get("caller_equivalence", {})
        expected_delta = 1 if f["id"] in rejected else 0
        check(eq.get("caller_next_order_id_delta") == expected_delta,
              "f105 caller delta mismatch for %s" % f.get("id"))
        for k in ("reply", "fills", "target_events_prefix", "tags_prefix", "state_tail"):
            check(eq.get(k) is True, "f105 equivalence %s failed for %s" % (k, f.get("id")))

    fs = rec.get("fixture_summary", {})
    check(fs.get("count") == 10, "root fixture count mismatch")
    check(fs.get("ids") == FIXTURE_IDS, "root fixture IDs mismatch")
    check(fs.get("accepted_fixtures") == 8 and fs.get("rejected_fixtures") == 2, "root accepted/rejected mismatch")
    check(fs.get("rejected_ids") == rejected, "root rejected_ids mismatch")
    check(fs.get("caller_rejection_next_order_id_delta") == 1, "root rejection delta mismatch")
    check(fs.get("caller_acceptance_next_order_id_delta") == 0, "root acceptance delta mismatch")
    check(fs.get("direct_vs_caller_equivalence_all_pass") is True, "root equivalence flag not true")
    check(fs.get("total_instructions") == 248133, "root instruction count mismatch")
    check("f105_aggregate_note" in fs, "root missing f105 aggregate discrepancy note")

    muts = f105_rec.get("mutations", {})
    named = muts.get("named", [])
    check(len(named) == 3 and all(m.get("outcome") == "differs" for m in named), "f105 named mutations mismatch")
    swept = muts.get("swept", {})
    check(swept.get("executed_conditional_jumps") == 99, "f105 swept jumps mismatch")
    check(swept.get("differs") == 34 and swept.get("stops") == 38 and swept.get("unchanged") == 27,
          "f105 mutation sweep counts mismatch")
    check(swept.get("probe_runs") == 264, "f105 probe runs mismatch")
    ms = rec.get("mutation_summary", {})
    check(ms.get("named_controls") == 3 and ms.get("named_controls_all_differ") is True, "root named mutation summary mismatch")
    check(ms.get("swept_conditional_jumps") == 99 and ms.get("differs") == 34 and ms.get("stops") == 38
          and ms.get("unchanged") == 27 and ms.get("probe_runs") == 264, "root sweep summary mismatch")
    check(f105_rec.get("equivalence_control", {}).get("all_pass") is True, "f105 equivalence all_pass not true")
    check(f105_rec.get("equivalence_control", {}).get("caller") == "0x58fc770", "f105 caller mismatch")
    check(f105_rec.get("equivalence_control", {}).get("call_site") == "0x58fcdce", "f105 call site mismatch")
    check(f105_rec.get("plan_boundary", {}).get("digest_bound_plan_present") is False, "f105 plan boundary mismatch")
    not_run_txt = " ".join(f105_rec.get("boundaries", {}).get("not_run", [])).lower()
    check("native execution" in not_run_txt, "f105 not_run missing native execution boundary")
    f105_auth = f105_rec.get("boundaries", {}).get("authorization", {})
    check("github" in (" ".join(f105_auth.keys()) + " " + " ".join(f105_auth.values())).lower(),
          "f105 authorization missing github read-only boundary")

    phases = rec.get("phases", {})
    check(phases.get("phase0_artifact_recovery") == "complete-hash-verified", "phase0 not complete")
    check(phases.get("native_target_execution") == "not-run-not-authorized", "native phase not not-run-not-authorized")
    check("offline-interpreter-only" in phases.get("phase1_direct_0x5901dd0_abi", ""), "phase1 boundary not offline-only")
    check("offline-interpreter-only" in phases.get("phase2_bounded_insert_order_fixtures", ""), "phase2 boundary not offline-only")

    auth = rec.get("authorization_boundaries", {})
    check(auth.get("execution_approval_required") is True, "execution approval not required")
    check(auth.get("execution_approval") == "not-authorized", "execution approval boundary mismatch")
    check(auth.get("target_execution") == "not-run-not-authorized", "target execution boundary mismatch")
    check(auth.get("target_executable_run") is False and auth.get("native_target_execution") is False,
          "native target execution flag must be false")
    check(auth.get("offline_interpreter_run") is True, "offline interpreter run should be true")
    check(auth.get("github_writes") == "single-pr-only", "github_writes must be single-pr-only")
    check(auth.get("pr_creation") == "one-evidence-backed-pr-only",
          "pr_creation must be one-evidence-backed-pr-only")
    check(auth.get("additional_prs") is False, "additional PRs must not be authorized")
    for key in ("issues_or_pr_comments", "reviews_or_self_approval", "merge_or_deployment",
                "keys_or_signing", "chain_actions", "money_movement",
                "whole_node_equivalence_claimed", "other_insert_callsites_run", "cancellation_run"):
        check(auth.get(key) is False, "authorization boundary %s must be false" % key)

    ship = rec.get("shipping_boundary", {})
    check(ship.get("single_evidence_backed_pr_authorized") is True,
          "single evidence-backed PR authorization missing")
    check(ship.get("max_pull_requests") == 1, "shipping boundary must allow exactly one PR")
    for key in ("issues", "comments", "reviews_or_self_approvals", "merges"):
        check(ship.get(key) == 0, "shipping boundary %s must be zero" % key)

    ov = rec.get("overlap", {})
    check("RE-003" in ov.get("distinct_from", []), "overlap distinctness missing RE-003")
    check("RE-008" in ov.get("distinct_from", []), "overlap distinctness missing RE-008")
    check(ov.get("upstream_main") == UPSTREAM_MAIN_SHA, "overlap audit upstream main mismatch")
    check(ov.get("packet_path_absent_at_upstream_main") is True,
          "packet path must be absent at audited upstream main")
    check(ov.get("re003_path_or_scope_overlap") == 0, "RE-003 overlap must be zero")
    check(ov.get("re003_incidental_references") == 1, "RE-003 incidental reference count mismatch")
    check(ov.get("re008_path_or_scope_overlap") == 0, "RE-008 overlap must be zero")
    check(ov.get("re008_incidental_references") == 2, "RE-008 incidental reference count mismatch")
    check(ov.get("open_prs_checked") == 7, "open PR checked count mismatch")
    check(ov.get("open_pr_numbers") == OPEN_PR_NUMBERS, "open PR numbers mismatch")
    check(ov.get("open_pr_path_overlap") == 0, "open PR path overlap must be zero")
    check(ov.get("open_pr_token_overlap") == 0, "open PR token overlap must be zero")
    check(ov.get("open_pr_search_queries") == ["RE-006", "book-insert-order", "0x5901dd0"],
          "open PR search query list mismatch")
    check(ov.get("open_pr_search_results") == 0, "open PR search results must be zero")
    check("whole-match-call" in ov.get("note", ""), "overlap note missing RE-006 scaffolding distinction")
    qstatus = [q.get("status") for q in rec.get("bounded_questions", [])]
    check(len(qstatus) == 3 and all(s == "answered-offline-interpreter-only" for s in qstatus),
          "bounded question status mismatch")
    disc = rec.get("disclosure", {})
    check(disc.get("provider") == "divebar" and disc.get("model") == "deepseek-flash"
          and disc.get("client") == "pi-coding-agent", "disclosure mismatch")

    checks_path = root / "recovery_checks.txt"
    if not checks_path.is_file():
        failures.append("missing recovery_checks.txt")
    else:
        checks = checks_path.read_text().lower()
        for needle in (TARGET_SHA, str(TARGET_SIZE), SHARED_PATH.lower(), LOCAL_PATH.lower(),
                       "match=size+sha256 exact", "f105_metadata_note", "superseded",
                       "overlap and open-pr audit", UPSTREAM_MAIN_SHA,
                       "open_prs_checked=7", "open_pr_path_overlap=0",
                       "open_pr_token_overlap=0", "open_pr_search_re-006=0 results"):
            check(needle.lower() in checks, "recovery_checks missing: %s" % needle)
        check("failed closed at phase 0 — pinned lfs object not recoverable" not in checks,
              "recovery_checks retains stale failed-closed premise as current")

    return {
        "ok": not failures,
        "root": str(root),
        "manifest_entries": len(entries),
        "f105_manifest_entries": len(F105_FILES),
        "fixtures": len(f105_fixtures),
        "accepted_fixtures": len(accepted),
        "rejected_fixtures": len(rejected),
        "mutations_named": len(named),
        "swept_conditional_jumps": swept.get("executed_conditional_jumps"),
        "artifact_availability": prov.get("availability"),
        "native_target_execution": phases.get("native_target_execution"),
        "failures": failures,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    result = verify_packet(args.root)
    if args.json:
        print(json.dumps(result, sort_keys=True, indent=1))
    else:
        print("ok=%s manifest_entries=%d f105_entries=%d fixtures=%d failures=%s" % (
            result["ok"], result.get("manifest_entries", 0), result.get("f105_manifest_entries", 0),
            result.get("fixtures", 0), result.get("failures")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
