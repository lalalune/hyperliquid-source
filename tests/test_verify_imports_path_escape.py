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


class VerifyImportsPathEscapeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / 'repo'
        self.outside = self.base / 'outside'
        (self.root / 'provenance').mkdir(parents=True)
        self.outside.mkdir()

    def write_manifests(self, files, repositories=()):
        (self.root / 'provenance/imports.json').write_text(
            json.dumps({'files': files}))
        (self.root / 'provenance/sources.json').write_text(
            json.dumps({'repositories': list(repositories)}))

    def entry(self, path, data):
        return {'path': path, 'size': len(data),
                'sha256': hashlib.sha256(data).hexdigest()}

    def make_git_repo(self, path):
        path.mkdir(parents=True)
        subprocess.run(['git', 'init', '-q', str(path)], check=True)
        for key, value in (('user.email', 't@example.invalid'),
                           ('user.name', 't')):
            subprocess.run(['git', '-C', str(path), 'config', key, value],
                           check=True)
        (path / 'file').write_text('x')
        subprocess.run(['git', '-C', str(path), 'add', 'file'], check=True)
        subprocess.run(['git', '-C', str(path), 'commit', '-q', '-m', 'one'],
                       check=True)
        return subprocess.check_output(
            ['git', '-C', str(path), 'rev-parse', 'HEAD'],
            text=True).strip()

    def test_import_path_outside_repository_rejected(self):
        # make verify must authenticate bytes committed in this repository;
        # a row escaping the root hashes whatever external file happens to
        # sit there, so the gate can pass on one machine while the pinned
        # evidence is absent from the checkout entirely.
        data = b'external bytes'
        (self.outside / 'pinned.txt').write_bytes(data)
        for path in ('../outside/pinned.txt',
                     str(self.outside / 'pinned.txt')):
            with self.subTest(path=path):
                self.write_manifests([self.entry(path, data)])
                with self.assertRaisesRegex(ValueError, 'escapes'):
                    verify_imports.verify(self.root)

    def test_import_symlink_outside_repository_rejected(self):
        data = b'external bytes'
        (self.outside / 'pinned.txt').write_bytes(data)
        try:
            (self.root / 'pinned.txt').symlink_to(self.outside / 'pinned.txt')
        except OSError:
            self.skipTest('symlinks unavailable')
        self.write_manifests([self.entry('pinned.txt', data)])
        with self.assertRaisesRegex(ValueError, 'escapes'):
            verify_imports.verify(self.root)

    def test_duplicate_import_spellings_rejected(self):
        data = b'good'
        (self.root / 'good.txt').write_bytes(data)
        self.write_manifests([self.entry('good.txt', data),
                              self.entry('./good.txt', data)])
        with self.assertRaisesRegex(ValueError, 'Duplicate path'):
            verify_imports.verify(self.root)

    def test_source_path_outside_repository_rejected(self):
        commit = self.make_git_repo(self.outside / 'src')
        for path in ('../outside/src', str(self.outside / 'src')):
            with self.subTest(path=path):
                self.write_manifests(
                    [], [{'path': path, 'commit': commit}])
                with self.assertRaisesRegex(ValueError, 'escapes'):
                    verify_imports.verify(self.root)

    def test_paths_inside_repository_still_verify(self):
        data = b'good'
        (self.root / 'good.txt').write_bytes(data)
        commit = self.make_git_repo(self.root / 'refs/sub')
        self.write_manifests([self.entry('good.txt', data)],
                             [{'path': 'refs/sub', 'commit': commit}])
        with contextlib.redirect_stdout(io.StringIO()):
            verify_imports.verify(self.root)


if __name__ == '__main__':
    unittest.main()
