"""A question may claim reviewed evidence only with a recorded review reference.

The catalogue counts questions whose evidence_status is "reviewed" as reviewed
evidence, so the status must be bound to the evidence_review records that
support it, mirroring the gate/evidence binding in catalogue.validate_progress.
"""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import question_registry


def fixture_root(mutate):
    temporary = tempfile.TemporaryDirectory(prefix='hl-question-registry-')
    root = Path(temporary.name)
    questions = root / 'research' / 'questions'
    questions.mkdir(parents=True)
    for source in sorted((ROOT / 'research' / 'questions').glob('*.json')):
        if source.name == 'ownership-snapshot.json':
            continue
        shutil.copyfile(source, questions / source.name)
    (root / 'provenance').mkdir()
    shutil.copyfile(ROOT / 'provenance' / 'artifacts.json', root / 'provenance' / 'artifacts.json')
    shutil.copyfile(ROOT / 'research' / 'components.json', root / 'research' / 'components.json')
    mutate(questions)
    return temporary, root


def set_fixture(questions, **changes):
    path = questions / 'qcp-checkpoint-replay-root-fixture.json'
    row = json.loads(path.read_text(encoding='utf-8'))
    row.update(changes)
    path.write_text(json.dumps(row, indent=2) + '\n', encoding='utf-8')


class ReviewedEvidenceTests(unittest.TestCase):
    def test_reviewed_without_a_review_reference_is_rejected(self):
        temporary, root = fixture_root(lambda q: set_fixture(q, evidence_status='reviewed', evidence_review=[]))
        with temporary:
            with self.assertRaisesRegex(ValueError, 'reviewed evidence requires at least one evidence review reference'):
                question_registry.load_questions(root)

    def test_recorded_questions_validate(self):
        temporary, root = fixture_root(lambda q: None)
        with temporary:
            self.assertEqual(len(question_registry.load_questions(root)), 5)

    def test_unreviewed_statuses_need_no_review_reference(self):
        temporary, root = fixture_root(
            lambda q: set_fixture(q, evidence_status='partial', evidence_review=[]))
        with temporary:
            question_registry.load_questions(root)


if __name__ == '__main__':
    unittest.main()
