"""Comprehensive #5391 acceptance tests for the bounded #115 question registry."""
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("question_registry", ROOT / "tools/question_registry.py")
REGISTRY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REGISTRY)

REPO_BASE = "https://github.com/lalalune/hyperliquid-source"


class QuestionRegistryIssue5391AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hl-qcp-i5391-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copytree(ROOT / "research/questions", self.root / "research/questions")
        for relative in ("provenance/artifacts.json", "research/components.json"):
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        self.known_ids = {row["question_id"] for row in REGISTRY.load_questions(self.root)}

    def mutate_question(self, question_id, fn):
        path = self.root / "research/questions" / f"{question_id}.json"
        row = json.loads(path.read_text(encoding="utf-8"))
        fn(row)
        path.write_text(json.dumps(row, indent=2) + "\n", encoding="utf-8")

    def empty_ledger(self, updated_at="2026-12-14T00:00:00Z"):
        return {
            "schema_version": 1,
            "coordinator": "maint-coord",
            "updated_at": updated_at,
            "grants": [],
        }

    # --- AC 4: strict validation including duplicate keys, self/duplicate deps ---
    def test_duplicate_json_keys_self_dep_and_duplicate_dep_rejected(self):
        path = self.root / "research/questions/qcp-root-selector.json"
        raw = path.read_text(encoding="utf-8")
        dup = raw.replace('"component": "storage",', '"component": "storage", "component": "storage",', 1)
        path.write_text(dup, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            REGISTRY.load_questions(self.root)

        path.write_text(raw, encoding="utf-8")
        self.mutate_question("qcp-root-selector", lambda r: r["dependencies"].append({
            "question_id": "qcp-root-selector",
            "kind": "soft",
            "contract": "self",
            "condition": "must fail",
        }))
        with self.assertRaisesRegex(ValueError, "cannot depend on itself"):
            REGISTRY.load_questions(self.root)

        path.write_text(raw, encoding="utf-8")
        self.mutate_question("qcp-root-cell-writer", lambda r: r["dependencies"].append({
            "question_id": "qcp-root-selector",
            "kind": "soft",
            "contract": "dup",
            "condition": "must fail",
        }))
        with self.assertRaisesRegex(ValueError, "duplicate dependency"):
            REGISTRY.load_questions(self.root)

    # --- AC 5: ready/blocked views identify exact unmet prerequisite conditions ---
    def test_ready_with_unmet_hard_prerequisite_is_rejected_and_blocked_lists_exact_unmet(self):
        self.mutate_question("qcp-expected-root-provenance", lambda r: r.update(
            readiness="ready", evidence_status="partial"
        ))
        self.mutate_question("qcp-checkpoint-replay-root-fixture", lambda r: r.update(
            readiness="ready", evidence_status="not-started"
        ))
        with self.assertRaisesRegex(ValueError, "ready question has unmet hard prerequisites: qcp-expected-root-provenance"):
            REGISTRY.load_questions(self.root)

        self.mutate_question("qcp-checkpoint-replay-root-fixture", lambda r: r.update(
            readiness="blocked", evidence_status="not-started"
        ))
        rendered_json, rendered_md = REGISTRY.render_question_catalogue(self.root)
        payload = json.loads(rendered_json)
        fixture_prereqs = payload["prerequisites_summary"]["qcp-checkpoint-replay-root-fixture"]
        self.assertEqual([u["question_id"] for u in fixture_prereqs["unmet"]], ["qcp-expected-root-provenance"])
        self.assertEqual(len(fixture_prereqs["met"]), 3)
        self.assertIn(
            "Unmet hard prerequisite `qcp-expected-root-provenance` (ready/partial): "
            "The H+1 input producer or an explicit fixture contract with provenance is established.",
            rendered_md,
        )
        self.assertIn("Met hard prerequisite `qcp-first-replay-key` (recorded/reviewed):", rendered_md)

    # --- AC 6: concurrent claim requests cannot create two active grants ---
    def test_concurrent_claims_cannot_create_two_active_grants(self):
        ledger = self.empty_ledger()
        g1 = REGISTRY.grant_reservation(
            ledger,
            question_id="qcp-expected-root-provenance",
            definition_revision="9b3363f8f",
            owner="alice",
            granted_at="2026-12-14T01:00:00Z",
            expires_at="2026-12-14T05:00:00Z",
            handoff_url=f"{REPO_BASE}/issues/3923#issuecomment-1001",
            known_question_ids=self.known_ids,
        )
        self.assertEqual(g1["reservation_revision"], 1)

        with self.assertRaisesRegex(ValueError, "concurrent claim rejected"):
            REGISTRY.grant_reservation(
                ledger,
                question_id="qcp-expected-root-provenance",
                definition_revision="9b3363f8f",
                owner="bob",
                granted_at="2026-12-14T02:00:00Z",
                expires_at="2026-12-14T06:00:00Z",
                handoff_url=f"{REPO_BASE}/issues/3923#issuecomment-1002",
                known_question_ids=self.known_ids,
            )

        # Direct forged ledger with two overlapping active grants must also fail validation.
        forged = json.loads(json.dumps(ledger))
        forged["grants"].append({
            "question_id": "qcp-expected-root-provenance",
            "definition_revision": "9b3363f8f",
            "owner": "bob",
            "reservation_revision": 2,
            "granted_at": "2026-12-14T02:00:00Z",
            "expires_at": "2026-12-14T06:00:00Z",
            "handoff_url": f"{REPO_BASE}/issues/3923#issuecomment-1002",
            "supersedes": None,
            "prior_work": [],
        })
        with self.assertRaisesRegex(ValueError, "concurrent active reservation grants are forbidden"):
            REGISTRY.validate_reservations(forged, self.known_ids)

    # --- AC 7: expired or superseded reservations cannot self-renew; reassignment preserves prior work ---
    def test_expired_and_superseded_cannot_renew_and_reassignment_preserves_prior_work(self):
        ledger = self.empty_ledger()
        handoff_1 = f"{REPO_BASE}/issues/3923#issuecomment-2001"
        handoff_2 = f"{REPO_BASE}/issues/3923#issuecomment-2002"
        handoff_3 = f"{REPO_BASE}/pull/7057"

        REGISTRY.grant_reservation(
            ledger,
            question_id="qcp-expected-root-provenance",
            definition_revision="9b3363f8f",
            owner="alice",
            granted_at="2026-12-14T01:00:00Z",
            expires_at="2026-12-14T03:00:00Z",
            handoff_url=handoff_1,
            known_question_ids=self.known_ids,
        )

        # Active reservation CAN be renewed before expiry.
        renewed = REGISTRY.renew_reservation(
            ledger,
            question_id="qcp-expected-root-provenance",
            reservation_revision=1,
            new_expires_at="2026-12-14T04:00:00Z",
            now="2026-12-14T02:30:00Z",
            known_question_ids=self.known_ids,
        )
        self.assertEqual(renewed["expires_at"], "2026-12-14T04:00:00Z")

        # Expired reservation CANNOT renew itself at or after expires_at.
        with self.assertRaisesRegex(ValueError, "expired reservation rev 1 cannot renew itself"):
            REGISTRY.renew_reservation(
                ledger,
                question_id="qcp-expected-root-provenance",
                reservation_revision=1,
                new_expires_at="2026-12-14T08:00:00Z",
                now="2026-12-14T04:00:00Z",
                known_question_ids=self.known_ids,
            )

        # Reassignment creates rev 2 superseding rev 1 and preserving prior work.
        g2 = REGISTRY.reassign_reservation(
            ledger,
            question_id="qcp-expected-root-provenance",
            new_owner="bob",
            definition_revision="9b3363f8f",
            granted_at="2026-12-14T04:05:00Z",
            expires_at="2026-12-14T08:00:00Z",
            handoff_url=handoff_2,
            known_question_ids=self.known_ids,
        )
        self.assertEqual(g2["reservation_revision"], 2)
        self.assertEqual(g2["supersedes"], 1)
        self.assertEqual(g2["prior_work"], [handoff_1])

        # Superseded rev 1 CANNOT renew itself even before its own old expiry.
        with self.assertRaisesRegex(ValueError, "superseded reservation rev 1 cannot renew itself"):
            REGISTRY.renew_reservation(
                ledger,
                question_id="qcp-expected-root-provenance",
                reservation_revision=1,
                new_expires_at="2026-12-14T09:00:00Z",
                now="2026-12-14T02:45:00Z",
                known_question_ids=self.known_ids,
            )

        # Second reassignment preserves BOTH prior handoffs.
        g3 = REGISTRY.reassign_reservation(
            ledger,
            question_id="qcp-expected-root-provenance",
            new_owner="carol",
            definition_revision="9b3363f8f",
            granted_at="2026-12-14T05:00:00Z",
            expires_at="2026-12-14T09:00:00Z",
            handoff_url=handoff_3,
            known_question_ids=self.known_ids,
        )
        self.assertEqual(g3["prior_work"], [handoff_1, handoff_2])

        # Dropping prior_work on reassignment fails validation.
        corrupted = json.loads(json.dumps(ledger))
        corrupted["grants"][-1]["prior_work"] = []
        with self.assertRaisesRegex(ValueError, "must preserve prior handoff and prior_work links"):
            REGISTRY.validate_reservations(corrupted, self.known_ids)

    # --- AC 8: ownership views distinguish unavailable data from unclaimed task ---
    def test_ownership_views_distinguish_unavailable_from_unclaimed_and_reserved(self):
        # Without reservations.json -> Reservation is unknown, NEVER unclaimed.
        _, rendered_missing = REGISTRY.render_question_catalogue(self.root)
        self.assertIn("Reservation: **unknown**", rendered_missing)
        self.assertNotIn("**unclaimed**", rendered_missing)

        # Malformed reservations.json -> still fails closed to unknown.
        res_path = self.root / "research/questions/reservations.json"
        res_path.write_text('{"schema_version": 1, "coordinator": ""}', encoding="utf-8")
        resolved, status = REGISTRY.reservation_state(self.root, self.known_ids)
        self.assertIsNone(resolved)
        self.assertIn("unknown", status)

        # Valid fresh coordinator ledger -> reserved question shows owner, others show unclaimed.
        now = datetime.now(timezone.utc).replace(microsecond=0)
        granted = now.isoformat().replace("+00:00", "Z")
        expires = now.replace(year=now.year + 1).isoformat().replace("+00:00", "Z")
        ledger = self.empty_ledger(updated_at=granted)
        REGISTRY.grant_reservation(
            ledger,
            question_id="qcp-expected-root-provenance",
            definition_revision="9b3363f8f",
            owner="alice",
            granted_at=granted,
            expires_at=expires,
            handoff_url=f"{REPO_BASE}/issues/3923#issuecomment-3001",
            known_question_ids=self.known_ids,
        )
        res_path.write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
        resolved, status = REGISTRY.reservation_state(self.root, self.known_ids, now=now)
        self.assertEqual(resolved["qcp-expected-root-provenance"]["status"], "reserved")
        self.assertEqual(resolved["qcp-first-replay-key"]["status"], "unclaimed")
        self.assertIn("fresh for 30 minutes", status)

        rendered_json, rendered_md = REGISTRY.render_question_catalogue(self.root)
        payload = json.loads(rendered_json)
        self.assertEqual(payload["reservations"]["qcp-expected-root-provenance"]["owner"], "alice")
        self.assertEqual(payload["reservations"]["qcp-first-replay-key"]["status"], "unclaimed")
        self.assertIn("**reserved** by @alice", rendered_md)
        self.assertIn("**unclaimed**", rendered_md)

    # --- AC 9: intentional independent verification remains possible despite overlapping binary ranges ---
    def test_overlapping_binary_ranges_flagged_without_blocking_independent_verification(self):
        questions = REGISTRY.load_questions(self.root)
        overlaps = REGISTRY.find_binary_overlaps(questions)
        cell_overlaps = [
            o for o in overlaps
            if set(o["questions"]) == {"qcp-root-selector", "qcp-root-cell-writer"}
            and o["overlap_start"] == "0x6500098"
            and o["overlap_end"] == "0x65000b0"
        ]
        self.assertEqual(len(cell_overlaps), 1)
        self.assertTrue(cell_overlaps[0]["independent_verification_allowed"])

        # Adding an independent verification range overlapping qcp-root-selector must remain valid.
        self.mutate_question("qcp-first-replay-key", lambda r: r["binary_ranges"].append({
            "start": "0x160bee0",
            "end": "0x160bf68",
            "purpose": "independent verification cross-check of selector FDE",
        }))
        questions_after = REGISTRY.load_questions(self.root)
        overlaps_after = REGISTRY.find_binary_overlaps(questions_after)
        self.assertTrue(any(
            set(o["questions"]) == {"qcp-first-replay-key", "qcp-root-selector"}
            and o["independent_verification_allowed"]
            for o in overlaps_after
        ))

        # Invalid binary range (start >= end) is rejected.
        self.mutate_question("qcp-root-selector", lambda r: r["binary_ranges"].append({
            "start": "0x65000b0", "end": "0x6500098", "purpose": "inverted",
        }))
        with self.assertRaisesRegex(ValueError, "binary range start must be less than end"):
            REGISTRY.load_questions(self.root)

    # --- AC 10: contradictory findings flag affected consumers without silently overwriting accepted evidence ---
    def test_contradiction_flags_transitive_consumers_and_preserves_accepted_evidence(self):
        REGISTRY.record_contradiction(
            self.root,
            "qcp-root-selector",
            url=f"{REPO_BASE}/pull/5088",
            summary="Caller-level challenge to selector mask interpretation.",
            against_review_url=f"{REPO_BASE}/pull/5584",
        )
        questions = {row["question_id"]: row for row in REGISTRY.load_questions(self.root)}
        # Accepted evidence status & review record must remain intact.
        self.assertEqual(questions["qcp-root-selector"]["evidence_status"], "reviewed")
        self.assertEqual(len(questions["qcp-root-selector"]["evidence_review"]), 1)

        # Direct dependent (qcp-root-cell-writer) AND transitive dependent (qcp-checkpoint-replay-root-fixture)
        # must both be flagged for reassessment.
        flagged = REGISTRY.find_affected_consumers(list(questions.values()))
        self.assertEqual(len(flagged), 1)
        self.assertEqual(
            flagged[0]["affected_question_ids"],
            ["qcp-checkpoint-replay-root-fixture", "qcp-root-cell-writer"],
        )
        self.assertEqual(flagged[0]["source_evidence_status_preserved"], "reviewed")

        _, rendered_md = REGISTRY.render_question_catalogue(self.root)
        self.assertIn("Open contradictions flagging downstream reassessment", rendered_md)
        self.assertIn("`qcp-checkpoint-replay-root-fixture`, `qcp-root-cell-writer`", rendered_md)

        # Attempting to silently delete the accepted review while an open contradiction exists must fail.
        self.mutate_question("qcp-root-selector", lambda r: r.update(
            evidence_status="partial", evidence_review=[]
        ))
        with self.assertRaisesRegex(ValueError, "open contradiction must preserve the accepted evidence review"):
            REGISTRY.load_questions(self.root)

    # --- AC 11: compact task context equips unfamiliar contributors without repo-wide audit ---
    def test_task_context_and_catalogue_expose_capabilities_owner_prior_work_and_stopping_conditions(self):
        context = REGISTRY.render_task_context("qcp-checkpoint-replay-root-fixture", self.root)
        for expected in (
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
            "Reservation: **unknown**",
            "Required capabilities:",
            "Exclude (stopping conditions):",
            "Prior attempts:",
            "[MET] Hard `qcp-expected-root-provenance`",
            "Acceptance requirements:",
            "Downstream consumer:",
        ):
            self.assertIn(expected, context)

        _, rendered_md = REGISTRY.render_question_catalogue(self.root)
        self.assertIn("- Required capabilities:", rendered_md)
        self.assertIn("- Scope exclude:", rendered_md)
        self.assertIn("- Evidence review:", rendered_md)
        self.assertIn("## Overlaps and contradictions", rendered_md)


if __name__ == "__main__":
    unittest.main()
