import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import verify_imports


class VerifyImportsIgnoredFilesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'repo'
        (self.root / 'provenance').mkdir(parents=True)
        self.source = self.root / 'upstream' / 'pinned'

    def git(self, *args):
        return subprocess.run(
            ['git', '-C', str(self.source), *args],
            check=True, capture_output=True, text=True).stdout.strip()

    def make_source(self, *, force_add_ignored=False):
        self.source.mkdir(parents=True)
        subprocess.run(['git', 'init', '-q', str(self.source)], check=True)
        for key, value in (('user.email', 't@example.invalid'),
                           ('user.name', 't')):
            self.git('config', key, value)
        (self.source / '.gitignore').write_text('target/\n')
        (self.source / 'file').write_text('x')
        self.git('add', '.gitignore', 'file')
        if force_add_ignored:
            (self.source / 'target').mkdir()
            (self.source / 'target' / 'kept.rs').write_text('tracked')
            self.git('add', '-f', 'target/kept.rs')
        self.git('commit', '-q', '-m', 'one')
        commit = self.git('rev-parse', 'HEAD')
        (self.root / 'provenance/imports.json').write_text(
            json.dumps({'files': []}))
        (self.root / 'provenance/sources.json').write_text(json.dumps(
            {'repositories': [{'path': 'upstream/pinned',
                               'commit': commit}]}))

    def test_clean_pinned_source_passes(self):
        self.make_source()
        verify_imports.verify(self.root)

    def test_ignored_untracked_file_rejected(self):
        # make verify must authenticate the pinned tree itself; porcelain
        # status hides ignored files, so a planted target/ artifact used to
        # pass while the checkout differed from the pinned commit.
        self.make_source()
        (self.source / 'target').mkdir()
        (self.source / 'target' / 'evil.rs').write_text('planted')
        status = self.git('status', '--porcelain', '--untracked-files=all')
        self.assertEqual(status, '')
        with self.assertRaisesRegex(ValueError, 'Ignored files'):
            verify_imports.verify(self.root)

    def test_tracked_file_matching_ignore_rule_passes(self):
        self.make_source(force_add_ignored=True)
        verify_imports.verify(self.root)


if __name__ == '__main__':
    unittest.main()
