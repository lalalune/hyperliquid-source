"""Ownership refresh must survive deleted-account and pending reviews.

GitHub returns ``user: null`` for a review left by a deleted account and
``submitted_at: null`` for a pending review. The refresh used to call
``.get`` on the null user (AttributeError) and compare a null
``submitted_at`` against a timestamp string (TypeError), aborting the
whole ownership snapshot instead of ignoring the unattributable review.
"""
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import question_registry as registry


class DeletedReviewerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        shutil.copytree(ROOT / 'research/questions', self.root / 'research/questions')
        for relative in ('provenance/artifacts.json', 'research/components.json'):
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)

    def test_deleted_and_pending_reviews_do_not_crash_refresh(self):
        reviews = [
            {'commit_id': 'abc', 'user': None, 'state': 'APPROVED',
             'submitted_at': '2026-01-01T00:00:00Z'},
            {'commit_id': 'abc', 'user': {'login': 'rev'}, 'state': 'COMMENTED',
             'submitted_at': None},
            {'commit_id': 'abc', 'user': {'login': 'rev'}, 'state': 'APPROVED',
             'submitted_at': '2026-01-02T00:00:00Z'},
        ]

        def fake(command, **kwargs):
            url = command[2]
            if '/issues/' in url:
                return json.dumps({'state': 'open', 'assignees': [], 'html_url': url})
            if '/reviews' in url:
                return json.dumps(reviews)
            if url.endswith('/requested_reviewers'):
                return '{"users": []}'
            return json.dumps({'state': 'open', 'head': {'sha': 'abc'},
                               'user': {'login': 'someone'}, 'html_url': url})

        with mock.patch.object(registry.subprocess, 'check_output', side_effect=fake):
            registry.refresh_ownership(self.root)
        snapshot = json.loads(
            (self.root / 'research/questions/ownership-snapshot.json').read_text())
        self.assertTrue(snapshot['pull_requests'])
        for pull in snapshot['pull_requests'].values():
            self.assertEqual(pull['review_state'], 'approved-on-current-head')


if __name__ == '__main__':
    unittest.main()
