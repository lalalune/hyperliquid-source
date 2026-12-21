"""Validated-reader tests for the question registry ownership snapshot."""
import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import question_registry as qr

ROOT = Path(__file__).resolve().parents[1]
REPO = qr.REPO
HEAD_SHA = 'a' * 40


def issue_raw(number, **over):
    data = {'state': 'open', 'assignees': [{'login': 'alice'}],
            'html_url': f'https://github.com/{REPO}/issues/{number}'}
    data.update(over)
    return json.dumps(data)


def pull_raw(number, **over):
    data = {'state': 'open', 'merged_at': None, 'head': {'sha': HEAD_SHA},
            'user': {'login': 'bob'},
            'html_url': f'https://github.com/{REPO}/pull/{number}'}
    data.update(over)
    return json.dumps(data)


def review(state='APPROVED', login='carol', sha=HEAD_SHA,
           at='2026-12-19T00:00:00Z'):
    return {'state': state, 'commit_id': sha,
            'user': {'login': login} if login else None, 'submitted_at': at}


class LivePositiveControls(unittest.TestCase):
    def test_live_snapshot_passes_and_is_byte_identical(self):
        path = ROOT / 'research/questions/ownership-snapshot.json'
        raw = path.read_bytes()
        data = qr.read_ownership_snapshot(ROOT)
        self.assertIsNotNone(data)
        self.assertEqual(data, json.loads(raw))
        self.assertEqual(json.dumps(data, indent=2, allow_nan=False) + '\n',
                         raw.decode('utf-8'))

    def test_live_questions_load_through_strict_reader(self):
        questions = qr.load_questions(ROOT)
        self.assertEqual(len(questions), 5)


class StrictReader(unittest.TestCase):
    def test_read_json_refusals(self):
        cases = [
            '{"a": 1, "a": 2}', '{"a": NaN}', '{"a": Infinity}',
            '{"a": -Infinity}', '{"a": 1e999}', '{"a": }', 'not json',
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'x.json'
            for raw in cases:
                with self.subTest(raw=raw):
                    path.write_text(raw, encoding='utf-8')
                    with self.assertRaisesRegex(ValueError, 'Cannot read'):
                        qr.read_json(path, root=Path(tmp))
            path.write_bytes(b'{"a": "\xff"}')
            with self.assertRaisesRegex(ValueError, 'invalid UTF-8'):
                qr.read_json(path, root=Path(tmp))
            path.write_text('{"a": [1, 2.5, "x", null, true]}',
                            encoding='utf-8')
            self.assertEqual(qr.read_json(path, root=Path(tmp)),
                             {'a': [1, 2.5, 'x', None, True]})


class GhResponses(unittest.TestCase):
    def test_issue_valid_and_mutations(self):
        self.assertEqual(qr._gh_issue(issue_raw(7), '7'),
                         {'state': 'open', 'assignees': ['alice'],
                          'url': f'https://github.com/{REPO}/issues/7'})
        bad = [
            issue_raw(7, state='merged'), issue_raw(7, state=None),
            issue_raw(7, assignees='alice'), issue_raw(7, assignees=[{}]),
            issue_raw(7, assignees=[{'login': ''}]),
            issue_raw(7, assignees=None),
            issue_raw(8),  # html_url names another issue
            '[]', '{"state": "closed", "state": "open", "assignees": [],'
                  ' "html_url": "https://github.com/%s/issues/7"}' % REPO,
            '{"state": NaN, "assignees": [], "html_url": "x"}',
        ]
        for raw in bad:
            with self.subTest(raw=raw[:60]):
                with self.assertRaises(ValueError):
                    qr._gh_issue(raw, '7')

    def test_pull_valid_and_mutations(self):
        pull = qr._gh_pull(pull_raw(9), '9')
        self.assertEqual((pull['author'], pull['merged'], pull['head_sha']),
                         ('bob', False, HEAD_SHA))
        merged = qr._gh_pull(
            pull_raw(9, state='closed', merged_at='2026-12-19T01:02:03Z'), '9')
        self.assertTrue(merged['merged'])
        bad = [
            pull_raw(9, state='merged'), pull_raw(9, merged_at='yesterday'),
            pull_raw(9, merged_at=123), pull_raw(9, head={}),
            pull_raw(9, head={'sha': 'xyz'}), pull_raw(9, head=None),
            pull_raw(9, user=None), pull_raw(9, user={'login': 3}),
            pull_raw(10), 'null',
        ]
        for raw in bad:
            with self.subTest(raw=raw[:60]):
                with self.assertRaises(ValueError):
                    qr._gh_pull(raw, '9')

    def test_reviews_valid_deleted_user_and_mutations(self):
        batch = qr._gh_reviews(json.dumps([review(), review(login=None)]), '9')
        self.assertEqual(len(batch), 2)
        bad = [
            '{}', '[1]', json.dumps([review(state='LGTM')]),
            json.dumps([review(sha=5)]),
            json.dumps([review(at='soon')]),
            json.dumps([{'state': 'APPROVED', 'commit_id': HEAD_SHA,
                         'user': {'name': 'x'}, 'submitted_at': None}]),
        ]
        for raw in bad:
            with self.subTest(raw=raw[:60]):
                with self.assertRaises(ValueError):
                    qr._gh_reviews(raw, '9')

    def test_requested_reviewers_missing_users_is_not_empty(self):
        self.assertEqual(
            qr._gh_requested_reviewers('{"users": [{"login": "dave"}]}', '9'),
            ['dave'])
        self.assertEqual(qr._gh_requested_reviewers('{"users": []}', '9'), [])
        for raw in ('{}', '{"users": "dave"}', '[]',
                    '{"users": [{"login": null}]}'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    qr._gh_requested_reviewers(raw, '9')


def valid_snapshot():
    return {
        'schema_version': 1, 'source': 'GitHub REST API via gh',
        'fetched_at': '2026-12-19T00:00:00Z',
        'issues': {'7': {'state': 'open', 'assignees': ['alice'],
                         'url': f'https://github.com/{REPO}/issues/7'}},
        'pull_requests': {'9': {'state': 'merged', 'author': 'bob',
                                'url': f'https://github.com/{REPO}/pull/9',
                                'review_state': 'merged'}},
    }


class SnapshotReader(unittest.TestCase):
    def read(self, tmp, raw):
        root = Path(tmp)
        (root / 'research/questions').mkdir(parents=True, exist_ok=True)
        (root / 'research/questions/ownership-snapshot.json').write_text(
            raw, encoding='utf-8')
        return qr.read_ownership_snapshot(root)

    def test_valid_snapshot_and_freshness(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = self.read(tmp, json.dumps(valid_snapshot()))
            self.assertEqual(data, valid_snapshot())

    def test_mutations_read_as_unknown(self):
        mutations = []
        for mutate in (
                lambda d: d.update(schema_version=99),
                lambda d: d.update(schema_version=True),
                lambda d: d.update(extra=1),
                lambda d: d.pop('source'),
                lambda d: d.update(fetched_at='2026-12-19T00:00:00'),
                lambda d: d.update(issues={'7': 'junk'}),
                lambda d: d['issues']['7'].update(assignees='alice'),
                lambda d: d['issues']['7'].update(state='merged'),
                lambda d: d['issues']['7'].update(
                    url=f'https://github.com/{REPO}/issues/8'),
                lambda d: d['pull_requests']['9'].update(state='open'),
                lambda d: d['pull_requests']['9'].update(review_state='lgtm'),
                lambda d: d['pull_requests']['9'].update(author=''),
                lambda d: d.update(pull_requests={'09': d['pull_requests']['9']}),
        ):
            data = copy.deepcopy(valid_snapshot())
            mutate(data)
            mutations.append(json.dumps(data))
        mutations.append('{"schema_version": 1, "schema_version": 1}')
        mutations.append('{"schema_version": NaN}')
        with tempfile.TemporaryDirectory() as tmp:
            for raw in mutations:
                with self.subTest(raw=raw[:70]):
                    self.assertIsNone(self.read(tmp, raw))


class RefreshOwnership(unittest.TestCase):
    def make_root(self, tmp):
        root = Path(tmp)
        (root / 'research/questions').mkdir(parents=True, exist_ok=True)
        (root / 'provenance').mkdir()
        for rel in ('research/components.json', 'provenance/artifacts.json'):
            shutil.copy(ROOT / rel, root / rel)
        for path in (ROOT / 'research/questions').glob('*.json'):
            if path.name != 'ownership-snapshot.json':
                shutil.copy(path, root / 'research/questions' / path.name)
        return root

    def fake_gh(self, overrides=None):
        overrides = overrides or {}

        def check_output(args, text=True):
            endpoint = args[2]
            if endpoint in overrides:
                return overrides[endpoint]
            parts = endpoint.split('/')
            number = parts[4].split('?')[0]
            if parts[3] == 'issues':
                return issue_raw(number)
            if len(parts) == 5:
                return pull_raw(number)
            if parts[5].startswith('reviews'):
                if 'page=2' in parts[5]:
                    return json.dumps([review()])
                # A full first page of deleted-account reviews forces the
                # pagination loop; the real approval lands on page two.
                return json.dumps([review(login=None)] * 100)
            return '{"users": [], "teams": []}'

        return check_output

    def test_refresh_writes_validated_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(tmp)
            with mock.patch.object(qr.subprocess, 'check_output',
                                   side_effect=self.fake_gh()):
                qr.refresh_ownership(root)
            data = qr.read_ownership_snapshot(root)
            self.assertIsNotNone(data)
            self.assertTrue(data['issues'])
            self.assertTrue(all(
                e['review_state'] == 'approved-on-current-head'
                for e in data['pull_requests'].values()))
            raw = (root / 'research/questions/ownership-snapshot.json') \
                .read_bytes()
            self.assertEqual(json.dumps(data, indent=2) + '\n',
                             raw.decode('utf-8'))

    def test_refused_refresh_leaves_snapshot_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(tmp)
            path = root / 'research/questions/ownership-snapshot.json'
            path.write_text(json.dumps(valid_snapshot(), indent=2) + '\n',
                            encoding='utf-8')
            before = path.read_bytes()
            questions = qr.load_questions(root)
            issue = qr.ISSUE_REF.fullmatch(
                questions[0]['linked_issue']['url']).group(1)
            pull = qr.PR_REF.fullmatch(
                questions[0]['prior_attempts'][0]['url']).group(1) \
                if questions[0]['prior_attempts'] else None
            cases = [{f'repos/{REPO}/issues/{issue}':
                      issue_raw(issue, assignees='alice')}]
            if pull:
                cases.append({f'repos/{REPO}/pulls/{pull}/requested_reviewers':
                              '{}'})
                cases.append({f'repos/{REPO}/pulls/{pull}':
                              '{"state": "closed", "state": "open"}'})
            for overrides in cases:
                with self.subTest(overrides=list(overrides)):
                    with mock.patch.object(
                            qr.subprocess, 'check_output',
                            side_effect=self.fake_gh(overrides)):
                        with self.assertRaises(ValueError):
                            qr.refresh_ownership(root)
                    self.assertEqual(path.read_bytes(), before)



class ReservationLedgerSchemaVersion(unittest.TestCase):
    def ledger(self, schema_version):
        return {'schema_version': schema_version, 'coordinator': 'alice',
                'updated_at': '2026-12-19T00:00:00Z', 'grants': []}

    def test_exact_int_schema_version_passes(self):
        data = self.ledger(1)
        self.assertIs(qr.validate_reservations(data, set()), data)

    def test_bool_float_and_int_subclass_schema_versions_refused(self):
        class One(int):
            pass

        for schema_version in (True, 1.0, One(1)):
            with self.subTest(schema_version=repr(schema_version)):
                with self.assertRaisesRegex(
                        ValueError, 'reservation ledger requires schema_version 1'):
                    qr.validate_reservations(self.ledger(schema_version), set())

if __name__ == '__main__':
    unittest.main()
