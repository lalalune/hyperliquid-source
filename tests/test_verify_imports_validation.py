"""Validated-reader tests for the provenance manifest gate."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from verify_imports import validate_imports, validate_sources, verify

ROOT = Path(__file__).resolve().parents[1]
DATA = b'x'
RECORD = {'path': 'a.txt', 'sha256': hashlib.sha256(DATA).hexdigest(), 'size': 1}
REPO = {'path': 'upstream/x', 'commit': 'a' * 40,
        'url': 'https://example.invalid/x.git'}


def imports(**overrides):
    manifest = {'source_root': '/elsewhere', 'imported_on': '2026-10-28',
                'files': [copy.deepcopy(RECORD)]}
    manifest.update(overrides)
    return manifest


def sources(**overrides):
    manifest = {'captured_on': '2026-10-28',
                'repositories': [copy.deepcopy(REPO)]}
    manifest.update(overrides)
    return manifest


class ValidateImportsTests(unittest.TestCase):
    def test_live_manifests_pass_unchanged_and_reserialize_identically(self):
        for name, validate in (('imports.json', validate_imports),
                               ('sources.json', validate_sources)):
            raw = (ROOT / 'provenance' / name).read_text(encoding='utf-8')
            manifest = json.loads(raw)
            self.assertIs(validate(manifest), manifest)
            self.assertEqual(json.dumps(manifest, indent=2) + '\n', raw)

    def test_valid_variants(self):
        validate_imports(imports())
        validate_imports({'files': [{**RECORD, 'origin': 'o', 'license': 'MIT',
                                     'future_field': {'any': [1, True, None]}}]})
        validate_imports({'files': [{**RECORD, 'size': 0}]})
        validate_sources(sources())
        validate_sources({'repositories': [{'path': 'upstream/x',
                                            'commit': '0123456789abcdef' * 2 + '01234567'}]})

    def test_empty_registries_refused(self):
        with self.assertRaisesRegex(ValueError, 'no imported files'):
            validate_imports({'files': []})
        with self.assertRaisesRegex(ValueError, 'no pinned repositories'):
            validate_sources({'repositories': []})

    def test_mistyped_records_refused(self):
        bad_files = [
            'a.txt', {}, {**RECORD, 'path': ''}, {**RECORD, 'path': 1},
            {k: v for k, v in RECORD.items() if k != 'sha256'},
            {**RECORD, 'sha256': RECORD['sha256'].upper()},
            {**RECORD, 'sha256': RECORD['sha256'][:63]},
            {**RECORD, 'sha256': 123},
            {k: v for k, v in RECORD.items() if k != 'size'},
            {**RECORD, 'size': True}, {**RECORD, 'size': 1.0},
            {**RECORD, 'size': -1}, {**RECORD, 'size': '1'},
            {**RECORD, 'origin': 1}, {**RECORD, 'license': None},
        ]
        for record in bad_files:
            with self.subTest(record=record), self.assertRaises(ValueError):
                validate_imports({'files': [record]})
        for manifest in ([], 'x', {}, {'files': {}}, imports(source_root=1),
                         imports(imported_on=None)):
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                validate_imports(manifest)

    def test_mistyped_repositories_refused(self):
        bad_repos = [
            'upstream/x', {}, {**REPO, 'path': ''}, {**REPO, 'path': '.'},
            {**REPO, 'path': 1},
            {k: v for k, v in REPO.items() if k != 'commit'},
            {**REPO, 'commit': 'A' * 40}, {**REPO, 'commit': 'a' * 39},
            {**REPO, 'commit': 123}, {**REPO, 'url': 1},
        ]
        for repo in bad_repos:
            with self.subTest(repo=repo), self.assertRaises(ValueError):
                validate_sources({'repositories': [repo]})
        for manifest in ([], {}, {'repositories': {}},
                         sources(captured_on=1)):
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                validate_sources(manifest)

    def test_subclass_containers_and_strings_refused(self):
        # JSON decoding yields exact dict/list/str; a subclass whose
        # accessors spell a different manifest on re-read must not
        # pass validation as the manifest verify() later consumes.
        class Dict(dict):
            pass

        class List(list):
            pass

        class Str(str):
            pass

        for manifest in (Dict(imports()), imports(files=List([RECORD])),
                         imports(files=[Dict(RECORD)]),
                         imports(files=[{**RECORD, 'path': Str('a.txt')}]),
                         imports(files=[{**RECORD,
                                         'sha256': Str(RECORD['sha256'])}]),
                         imports(source_root=Str('/elsewhere')),
                         imports(files=[{**RECORD, 'origin': Str('o')}])):
            with self.subTest(manifest=manifest), \
                    self.assertRaises(ValueError):
                validate_imports(manifest)
        for manifest in (Dict(sources()),
                         sources(repositories=List([REPO])),
                         sources(repositories=[Dict(REPO)]),
                         sources(repositories=[{**REPO,
                                                'path': Str(REPO['path'])}]),
                         sources(repositories=[{**REPO,
                                                'commit': Str(REPO['commit'])}]),
                         sources(captured_on=Str('2026-10-28')),
                         sources(repositories=[{**REPO,
                                                'url': Str(REPO['url'])}])):
            with self.subTest(manifest=manifest), \
                    self.assertRaises(ValueError):
                validate_sources(manifest)


class VerifyGateTests(unittest.TestCase):
    def run_verify(self, imports_text, sources_text, files=None):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'provenance').mkdir()
            for relative, content in (files or {}).items():
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
            (root / 'provenance/imports.json').write_bytes(
                imports_text if isinstance(imports_text, bytes)
                else imports_text.encode())
            (root / 'provenance/sources.json').write_text(sources_text)
            verify(root)

    def test_malformed_documents_refused(self):
        good_sources = json.dumps(sources())
        for text in ('{oops', '', '[]',
                      '{"files": [], "files": []}',
                      '{"files": [{"path": "a.txt", "path": "b.txt"}]}',
                      '{"files": [' + json.dumps(RECORD) + '], "x": NaN}',
                      '{"files": [' + json.dumps(RECORD) + '], "x": Infinity}',
                      '{"files": [' + json.dumps(RECORD) + '], "x": -Infinity}',
                      '{"files": [' + json.dumps(RECORD) + '], "x": 1e999}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.run_verify(text, good_sources, {'a.txt': DATA})
        with self.assertRaisesRegex(ValueError, 'Invalid manifest'):
            self.run_verify(b'\xff\xfe{}', good_sources)

    def test_whole_registry_validated_before_filesystem(self):
        # A malformed later record / second manifest is reported as
        # itself, not masked by the missing first imported file.
        bad = {'files': [{'path': 'missing.txt', 'sha256': '0' * 64,
                          'size': 1},
                         {'path': 'b.txt'}]}
        with self.assertRaisesRegex(ValueError, 'Invalid import manifest record'):
            self.run_verify(json.dumps(bad), json.dumps(sources()))
        with self.assertRaisesRegex(ValueError, 'Invalid source repository record'):
            self.run_verify(json.dumps({'files': [{'path': 'missing.txt',
                                                   'sha256': '0' * 64,
                                                   'size': 1}]}),
                            '{"repositories": [{"path": "upstream/x"}]}')

    def test_bool_and_float_sizes_no_longer_verify(self):
        for size in ('true', '1.0'):
            text = ('{"files": [{"path": "a.txt", "sha256": "'
                    + RECORD['sha256'] + '", "size": ' + size + '}]}')
            with self.subTest(size=size), self.assertRaises(ValueError):
                self.run_verify(text, json.dumps(sources()), {'a.txt': DATA})


if __name__ == '__main__':
    unittest.main()
