import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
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
        self.repo = self.root / 'refs/sub'
        self.repo.mkdir(parents=True)
        (self.repo / 'file').write_text('x')
        for args in (['init', '-q'], ['config', 'user.email', 't@example.invalid'],
                     ['config', 'user.name', 't'], ['add', 'file'],
                     ['commit', '-q', '-m', 'one']):
            subprocess.run(['git', '-C', str(self.repo), *args], check=True)
        commit = subprocess.check_output(
            ['git', '-C', str(self.repo), 'rev-parse', 'HEAD'], text=True).strip()
        self.repositories = [{'path': 'refs/sub', 'commit': commit}]
        data = b'good'
        (self.root / 'bin').mkdir()
        (self.root / 'bin/node').write_bytes(data)
        self.files = [{'path': 'bin/node', 'size': len(data),
                       'sha256': hashlib.sha256(data).hexdigest()}]

    def write_manifests(self, files, repositories):
        (self.root / 'provenance/imports.json').write_text(
            json.dumps({'files': files}))
        (self.root / 'provenance/sources.json').write_text(
            json.dumps({'repositories': repositories}))

    def test_non_string_or_empty_import_path_rejected(self):
        # A list path crashed the duplicate check with TypeError and an
        # int/None path crashed the root join, escaping the one-line
        # ValueError diagnostic the CLI prints for malformed manifests.
        for path in (['bin/node'], 123, None, ''):
            with self.subTest(path=path):
                self.write_manifests([{'path': path, 'size': 0,
                                       'sha256': hashlib.sha256(b'').hexdigest()}],
                                     self.repositories)
                with self.assertRaisesRegex(ValueError,
                                            'Invalid import manifest record'):
                    verify_imports.verify(self.root)

    def test_non_string_or_root_repository_path_rejected(self):
        # '' and '.' resolve to the repository root itself, so the root
        # checkout could pass as its own pinned source reference.
        for path in (['refs/repo'], 123, None, '', '.', 'refs/..'):
            with self.subTest(path=path):
                self.write_manifests(
                    self.files, [{'path': path, 'commit': '0' * 40}])
                with self.assertRaisesRegex(ValueError,
                                            'Invalid source repository record'):
                    verify_imports.verify(self.root)

    def test_valid_import_path_still_verifies(self):
        self.write_manifests(self.files, self.repositories)
        with contextlib.redirect_stdout(io.StringIO()):
            verify_imports.verify(self.root)


if __name__ == '__main__':
    unittest.main()
