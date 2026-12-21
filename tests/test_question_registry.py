"""The pilot exposes discovery work and rejects broken prerequisite records."""
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('question_registry', ROOT / 'tools/question_registry.py')
REGISTRY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REGISTRY)


class QuestionRegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copytree(ROOT / 'research/questions', self.root / 'research/questions')
        for relative in ('provenance/artifacts.json', 'research/components.json'):
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)

    def change(self, question_id, mutate):
        target = self.root / 'research/questions' / (question_id + '.json')
        row = json.loads(target.read_text())
        mutate(row)
        target.write_text(json.dumps(row))

    def test_recorded_pilot_questions_and_ready_blocked_rendering(self):
        rows = {row['question_id']: row for row in REGISTRY.load_questions(self.root)}
        discovery = rows['qcp-expected-root-provenance']
        self.assertEqual(discovery['work_type'], 'discovery')
        self.assertEqual(discovery['readiness'], 'recorded')
        self.assertEqual(discovery['evidence_status'], 'reviewed')
        self.assertEqual(discovery['dependencies'], [])
        fixture = rows['qcp-checkpoint-replay-root-fixture']
        self.assertEqual(fixture['readiness'], 'recorded')
        self.assertEqual(fixture['evidence_status'], 'partial')
        _, rendered = REGISTRY.render_question_catalogue(self.root)
        self.assertIn('Reservation: **unknown**', rendered)
        recorded = rendered.split('## Evidence-recorded\n', 1)[1].split('## In progress', 1)[0]
        self.assertIn('qcp-expected-root-provenance', recorded)
        self.assertIn('qcp-checkpoint-replay-root-fixture', recorded)

        # Verify ready/blocked section rendering when a prerequisite is still open.
        self.change('qcp-expected-root-provenance', lambda row: row.update(readiness='ready', evidence_status='partial'))
        self.change('qcp-checkpoint-replay-root-fixture', lambda row: row.update(readiness='blocked', evidence_status='not-started'))
        _, rendered_open = REGISTRY.render_question_catalogue(self.root)
        ready = rendered_open.split('## Ready\n', 1)[1].split('## Evidence-recorded', 1)[0]
        self.assertIn('qcp-expected-root-provenance', ready)
        self.assertNotIn('qcp-checkpoint-replay-root-fixture', ready)

    def test_review_queue_distinguishes_a_complete_snapshot_from_a_missing_attempt(self):
        path = self.root / 'research/questions/ownership-snapshot.json'
        snapshot = json.loads(path.read_text())
        for pull in snapshot['pull_requests'].values():
            pull.update(state='merged', review_state='merged')
        path.write_text(json.dumps(snapshot))
        _, rendered = REGISTRY.render_question_catalogue(self.root)
        self.assertIn(f"No linked attempts awaited review as of {snapshot['fetched_at']}", rendered)
        del snapshot['pull_requests']['5584']
        path.write_text(json.dumps(snapshot))
        _, rendered = REGISTRY.render_question_catalogue(self.root)
        self.assertIn('Unknown for attempts missing from the snapshot', rendered)
        self.assertNotIn('No linked attempts awaited review', rendered)

    def test_wrong_target_digest_is_rejected(self):
        self.change('qcp-expected-root-provenance', lambda row: row['target'].update(sha256='0' * 64))
        with self.assertRaisesRegex(ValueError, 'target digest differs'):
            REGISTRY.load_questions(self.root)

    def test_missing_dependency_reference_is_rejected(self):
        self.change('qcp-checkpoint-replay-root-fixture', lambda row: row['dependencies'][0].update(question_id='qcp-does-not-exist'))
        with self.assertRaisesRegex(ValueError, 'missing dependency'):
            REGISTRY.load_questions(self.root)

    def test_hard_dependency_cycle_is_rejected(self):
        self.change('qcp-expected-root-provenance', lambda row: row['dependencies'].append({
            'question_id': 'qcp-checkpoint-replay-root-fixture', 'kind': 'hard',
            'contract': 'counterfactual prerequisite', 'condition': 'must be established',
        }))
        with self.assertRaisesRegex(ValueError, 'hard dependency cycle'):
            REGISTRY.load_questions(self.root)

    def test_empty_acceptance_is_rejected(self):
        self.change('qcp-expected-root-provenance', lambda row: row.update(acceptance_requirements=[]))
        with self.assertRaisesRegex(ValueError, 'acceptance requirements'):
            REGISTRY.load_questions(self.root)

    def test_empty_consumer_is_rejected(self):
        self.change('qcp-expected-root-provenance', lambda row: row.update(downstream_consumer=''))
        with self.assertRaisesRegex(ValueError, 'downstream_consumer'):
            REGISTRY.load_questions(self.root)

    def test_invalid_prior_attempt_reference_is_rejected(self):
        self.change('qcp-expected-root-provenance', lambda row: row['prior_attempts'][0].update(url='https://example.invalid/pull/4157'))
        with self.assertRaisesRegex(ValueError, 'invalid prior pull request reference'):
            REGISTRY.load_questions(self.root)

    def test_duplicate_question_id_is_rejected(self):
        self.change('qcp-expected-root-provenance', lambda row: row.update(question_id='qcp-first-replay-key'))
        with self.assertRaisesRegex(ValueError, 'question ID does not match its filename'):
            REGISTRY.load_questions(self.root)

    def test_invalid_readiness_is_rejected(self):
        self.change('qcp-expected-root-provenance', lambda row: row.update(readiness='complete'))
        with self.assertRaisesRegex(ValueError, 'invalid readiness state'):
            REGISTRY.load_questions(self.root)


class OwnershipSnapshotAsciiDigitTests(unittest.TestCase):
    def snapshot(self, number):
        return {"schema_version": 1, "source": "test",
                "fetched_at": "2026-12-20T00:00:00Z",
                "issues": {number: {"state": "open", "assignees": [],
                                    "url": f"https://github.com/{REGISTRY.REPO}/issues/{number}"}},
                "pull_requests": {}}

    def test_non_ascii_issue_key_is_not_a_number(self):
        for number in ("\u00b2", "\uff14\uff12"):
            with self.subTest(number=number), self.assertRaisesRegex(
                    ValueError, "is not a number"):
                REGISTRY.validate_ownership_snapshot(self.snapshot(number))

    def test_ascii_issue_key_still_validates(self):
        data = self.snapshot("42")
        self.assertIs(REGISTRY.validate_ownership_snapshot(data), data)


if __name__ == '__main__':
    unittest.main()
