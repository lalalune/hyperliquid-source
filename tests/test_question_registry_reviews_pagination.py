"""Ownership refresh must read every page of a pull request's reviews."""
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

HEAD_SHA = 'ab' * 20


def web_url(path):
    """The html_url GitHub returns for an API path of the repository."""
    return ('https://github.com/' + path.removeprefix('repos/')
            .replace('/pulls/', '/pull/'))


def review(login, state, submitted_at):
    return {'commit_id': HEAD_SHA, 'user': {'login': login}, 'state': state,
            'submitted_at': submitted_at}


class ReviewsPaginationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        shutil.copytree(ROOT / 'research/questions', self.root / 'research/questions')
        for relative in ('provenance/artifacts.json', 'research/components.json'):
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)

    def test_latest_review_beyond_first_page_decides_state(self):
        first_page = [review('rev', 'CHANGES_REQUESTED', '2026-01-01T00:00:00Z')]
        first_page += [review(f'other{index}', 'COMMENTED', '2026-01-01T00:00:00Z')
                       for index in range(99)]
        second_page = [review('rev', 'APPROVED', '2026-01-02T00:00:00Z')]
        requested = []

        def fake(command, **kwargs):
            url = command[2]
            requested.append(url)
            if '/issues/' in url:
                return json.dumps({'state': 'open', 'assignees': [],
                                   'html_url': web_url(url)})
            if '/reviews' in url:
                return json.dumps(second_page if 'page=2' in url else first_page)
            if url.endswith('/requested_reviewers'):
                return '{"users": []}'
            return json.dumps({'state': 'open', 'head': {'sha': HEAD_SHA},
                               'user': {'login': 'someone'},
                               'html_url': web_url(url)})

        with mock.patch.object(registry.subprocess, 'check_output', side_effect=fake):
            registry.refresh_ownership(self.root)
        snapshot = json.loads(
            (self.root / 'research/questions/ownership-snapshot.json').read_text())
        self.assertTrue(snapshot['pull_requests'])
        self.assertTrue(any('page=2' in url for url in requested))
        for pull in snapshot['pull_requests'].values():
            self.assertEqual(pull['review_state'], 'approved-on-current-head')


if __name__ == '__main__':
    unittest.main()
