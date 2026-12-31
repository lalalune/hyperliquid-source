#!/usr/bin/env python3
"""Offline acceptance verifier for #5391 bounded question registry pilot closure."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REPO_BASE = "https://github.com/lalalune/hyperliquid-source"
PILOT_PACKETS = (
    "research/work-items/RE-017-node115-replay-key-source",
    "research/work-items/RE-009-node115-root-digest-selector",
    "research/work-items/RE-009-node115-root-digest-cell-writer",
    "research/work-items/RE-009-node115-expected-root-provenance",
    "research/work-items/RE-009-node115-checkpoint-replay-root-fixture",
)


def _load_registry():
    spec = importlib.util.spec_from_file_location("question_registry", ROOT / "tools/question_registry.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_target(root: Path = ROOT) -> str:
    target = root / TARGET_REL
    if not target.is_file():
        raise AssertionError(f"missing target artifact {target}")
    digest = sha256_file(target)
    if digest != TARGET_SHA256:
        raise AssertionError(f"target SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    return digest


def verify_packet_manifests(root: Path = ROOT) -> int:
    verified = 0
    for rel in PILOT_PACKETS:
        packet_dir = root / rel
        manifest = packet_dir / "MANIFEST.sha256"
        if not manifest.is_file():
            raise AssertionError(f"missing MANIFEST.sha256 in {rel}")
        for line in manifest.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            expected, filename = line.split(None, 1)
            filename = filename.lstrip("*")
            actual = sha256_file(packet_dir / filename)
            if actual != expected:
                raise AssertionError(f"manifest mismatch in {rel}/{filename}: {actual} != {expected}")
        verified += 1
    return verified


def verify_pilot(root: Path = ROOT) -> dict:
    reg = _load_registry()
    questions = reg.load_questions(root)
    if len(questions) != 5:
        raise AssertionError(f"expected 5 pilot questions, got {len(questions)}")
    for row in questions:
        if row["target"]["sha256"] != TARGET_SHA256:
            raise AssertionError(f"{row['question_id']}: wrong target digest")
        fixture = row["question_id"] == "qcp-checkpoint-replay-root-fixture"
        if row["readiness"] != "recorded":
            raise AssertionError(f"{row['question_id']}: expected recorded")
        # The integration fixture consumes four reviewed contracts. Their
        # review references cannot establish a review of the fixture itself.
        if fixture and row["evidence_status"] == "partial" and not row["evidence_review"]:
            continue
        if row["evidence_status"] != "reviewed" or not row["evidence_review"]:
            raise AssertionError(f"{row['question_id']}: expected reviewed evidence and a reference")
    overlaps = reg.find_binary_overlaps(questions)
    cell_overlap = [
        o for o in overlaps
        if set(o["questions"]) == {"qcp-root-selector", "qcp-root-cell-writer"}
        and o["overlap_start"] == "0x6500098"
        and o["overlap_end"] == "0x65000b0"
        and o["independent_verification_allowed"]
    ]
    if len(cell_overlap) != 1:
        raise AssertionError("expected verified .bss 0x6500098..0x65000b0 overlap between selector and writer")
    rendered_json, rendered_md = reg.render_question_catalogue(root)
    payload = json.loads(rendered_json)
    if len(payload["questions"]) != 5:
        raise AssertionError("rendered questions.json count mismatch")
    for required_text in ("Reservation: **unknown**", "- Required capabilities:", "## Overlaps and contradictions"):
        if required_text not in rendered_md:
            raise AssertionError(f"rendered QUESTIONS.md missing {required_text!r}")
    context = reg.render_task_context("qcp-checkpoint-replay-root-fixture", root)
    if TARGET_SHA256 not in context or "Required capabilities:" not in context:
        raise AssertionError("task context missing target digest or capabilities")
    return {
        "questions": len(questions),
        "reviewed": sum(q["evidence_status"] == "reviewed" for q in questions),
        "overlaps": len(overlaps),
        "open_contradictions": len(reg.find_affected_consumers(questions)),
    }


def _expect_value_error(label, fn):
    try:
        fn()
    except ValueError:
        return label
    raise AssertionError(f"negative control did not fail closed: {label}")


def run_negative_controls(root: Path = ROOT) -> int:
    reg = _load_registry()
    rejected = []
    with tempfile.TemporaryDirectory(prefix="hl-i5391-verify-") as tmp:
        base = Path(tmp)
        shutil.copytree(root / "research/questions", base / "research/questions")
        for rel in ("provenance/artifacts.json", "research/components.json"):
            dst = base / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / rel, dst)
        known = {q["question_id"] for q in reg.load_questions(base)}

        def copy_env():
            env = Path(tempfile.mkdtemp(dir=tmp))
            shutil.copytree(base / "research", env / "research")
            shutil.copytree(base / "provenance", env / "provenance")
            return env

        # 1. Wrong target digest
        e1 = copy_env()
        p1 = e1 / "research/questions/qcp-root-selector.json"
        d1 = json.loads(p1.read_text(encoding="utf-8"))
        d1["target"]["sha256"] = "0" * 64
        p1.write_text(json.dumps(d1, sort_keys=True), encoding="utf-8")
        rejected.append(_expect_value_error("wrong target digest", lambda: reg.load_questions(e1)))

        # 2. Ready question with unmet hard prerequisite
        e2 = copy_env()
        for qid, updates in (
            ("qcp-expected-root-provenance", {"readiness": "ready", "evidence_status": "partial"}),
            ("qcp-checkpoint-replay-root-fixture", {"readiness": "ready", "evidence_status": "not-started"}),
        ):
            pq = e2 / "research/questions" / f"{qid}.json"
            dq = json.loads(pq.read_text(encoding="utf-8"))
            dq.update(updates)
            pq.write_text(json.dumps(dq, sort_keys=True), encoding="utf-8")
        rejected.append(_expect_value_error("ready with unmet hard prereq", lambda: reg.load_questions(e2)))

        # 3. Concurrent active reservation claims
        ledger = {"schema_version": 1, "coordinator": "coord", "updated_at": "2026-12-14T00:00:00Z", "grants": []}
        reg.grant_reservation(
            ledger, question_id="qcp-expected-root-provenance", definition_revision="9b3363f8f",
            owner="alice", granted_at="2026-12-14T01:00:00Z", expires_at="2026-12-14T03:00:00Z",
            handoff_url=f"{REPO_BASE}/issues/3923#issuecomment-1", known_question_ids=known,
        )
        rejected.append(_expect_value_error("concurrent claims", lambda: reg.grant_reservation(
            ledger, question_id="qcp-expected-root-provenance", definition_revision="9b3363f8f",
            owner="bob", granted_at="2026-12-14T02:00:00Z", expires_at="2026-12-14T04:00:00Z",
            handoff_url=f"{REPO_BASE}/issues/3923#issuecomment-2", known_question_ids=known,
        )))

        # 4. Expired reservation self-renewal
        rejected.append(_expect_value_error("expired self-renewal", lambda: reg.renew_reservation(
            ledger, question_id="qcp-expected-root-provenance", reservation_revision=1,
            new_expires_at="2026-12-14T06:00:00Z", now="2026-12-14T03:00:00Z", known_question_ids=known,
        )))

        # 5. Superseded reservation self-renewal
        reg.reassign_reservation(
            ledger, question_id="qcp-expected-root-provenance", new_owner="bob",
            definition_revision="9b3363f8f", granted_at="2026-12-14T03:10:00Z",
            expires_at="2026-12-14T06:00:00Z", handoff_url=f"{REPO_BASE}/issues/3923#issuecomment-3",
            known_question_ids=known,
        )
        rejected.append(_expect_value_error("superseded self-renewal", lambda: reg.renew_reservation(
            ledger, question_id="qcp-expected-root-provenance", reservation_revision=1,
            new_expires_at="2026-12-14T05:00:00Z", now="2026-12-14T02:00:00Z", known_question_ids=known,
        )))

        # 6. Reassignment dropping prior_work
        forged = json.loads(json.dumps(ledger, sort_keys=True))
        forged["grants"][-1]["prior_work"] = []
        rejected.append(_expect_value_error(
            "reassignment drops prior_work", lambda: reg.validate_reservations(forged, known)
        ))

        # 7. Open contradiction silently deleting accepted review
        e7 = copy_env()
        reg.record_contradiction(
            e7, "qcp-root-selector", url=f"{REPO_BASE}/pull/5088",
            summary="challenge", against_review_url=f"{REPO_BASE}/pull/5584",
        )
        p7 = e7 / "research/questions/qcp-root-selector.json"
        d7 = json.loads(p7.read_text(encoding="utf-8"))
        d7["evidence_status"] = "partial"
        d7["evidence_review"] = []
        p7.write_text(json.dumps(d7, sort_keys=True), encoding="utf-8")
        rejected.append(_expect_value_error(
            "contradiction deletes accepted review", lambda: reg.load_questions(e7)
        ))
    return len(rejected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="also execute all negative/corruption controls")
    args = parser.parse_args()
    verify_target(ROOT)
    manifests = verify_packet_manifests(ROOT)
    summary = verify_pilot(ROOT)
    controls = run_negative_controls(ROOT) if args.self_test else 0
    review_complete = summary["reviewed"] == summary["questions"]
    print(
        f"RE-009 checkpoint pilot: target={TARGET_SHA256[:12]}..., "
        f"{summary['reviewed']}/{summary['questions']} reviewed pilot questions, "
        f"{manifests}/{len(PILOT_PACKETS)} prerequisite manifests valid, "
        f"{summary['overlaps']} reviewed binary overlap(s), "
        f"{controls} negative control(s) rejected. Full review complete: {review_complete}"
    )
    if not review_complete:
        raise AssertionError("checkpoint replay fixture still lacks a recorded evidence review")


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, ValueError, OSError) as exc:
        print(f"verification failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
