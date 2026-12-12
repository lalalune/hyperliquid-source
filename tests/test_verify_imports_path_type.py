import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import verify_imports


class VerifyImportsPathTypeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'provenance').mkdir()

    def write_manifests(self, files, repositories=()):
        (self.root / 'provenance/imports.json').write_text(
            json.dumps({'files': files}))
        (self.root / 'provenance/sources.json').write_text(
            json.dumps({'repositories': list(repositories)}))

    def test_non_string_or_empty_import_path_rejected(self):
        # A list path crashed the duplicate check with TypeError and an
        # int/None path crashed the root join, escaping the one-line
        # ValueError diagnostic the CLI prints for malformed manifests.
        for path in (['bin/node'], 123, None, ''):
            with self.subTest(path=path):
                self.write_manifests([{'path': path, 'size': 0,
                                       'sha256': hashlib.sha256(b'').hexdigest()}])
                with self.assertRaisesRegex(ValueError,
                                            'Invalid import manifest record'):
                    verify_imports.verify(self.root)

    def test_non_string_or_root_repository_path_rejected(self):
        # '' and '.' resolve to the repository root itself, so the root
        # checkout could pass as its own pinned source reference.
        for path in (['refs/repo'], 123, None, '', '.', 'refs/..'):
            with self.subTest(path=path):
                self.write_manifests(
                    [], [{'path': path, 'commit': '0' * 40}])
                with self.assertRaisesRegex(ValueError,
                                            'Invalid source repository record'):
                    verify_imports.verify(self.root)

    def test_valid_import_path_still_verifies(self):
        data = b'good'
        (self.root / 'bin').mkdir()
        (self.root / 'bin/node').write_bytes(data)
        self.write_manifests([{'path': 'bin/node', 'size': len(data),
                               'sha256': hashlib.sha256(data).hexdigest()}])
        with contextlib.redirect_stdout(io.StringIO()):
            verify_imports.verify(self.root)


if __name__ == '__main__':
    unittest.main()



class VerifyImportsContainmentTests(VerifyImportsPathTypeTests):
    def entry(self, path):
        return {'path': path, 'size': 4, 'sha256': hashlib.sha256(b'good').hexdigest()}

    def test_import_path_escaping_root_rejected(self):
        for path in ('../outside.txt', '/tmp/outside.txt', 'a/../../outside.txt'):
            with self.subTest(path=path):
                self.write_manifests([self.entry(path)])
                with self.assertRaisesRegex(ValueError, 'escapes repository root'):
                    verify_imports.verify(self.root)

    def test_dot_slash_duplicate_import_rejected(self):
        self.write_manifests([self.entry('good.txt'), self.entry('./good.txt')])
        with self.assertRaisesRegex(ValueError, 'Duplicate path in imports manifest'):
            verify_imports.verify(self.root)

    def test_source_path_escaping_root_rejected(self):
        for path in ('../repo', '/tmp/repo', 'refs/../../repo'):
            with self.subTest(path=path):
                self.write_manifests([], [{'path': path, 'commit': '0' * 40}])
                with self.assertRaisesRegex(ValueError, 'Invalid source repository record'):
                    verify_imports.verify(self.root)

    def test_dot_slash_duplicate_source_rejected(self):
        repos = [{'path': 'refs/repo', 'commit': '0' * 40}, {'path': './refs/repo', 'commit': '0' * 40}]
        self.write_manifests([], repos)
        with self.assertRaisesRegex(ValueError, 'Duplicate path in sources manifest'):
            verify_imports.verify(self.root)
