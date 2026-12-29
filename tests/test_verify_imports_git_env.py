import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import verify_imports


class VerifyImportsGitEnvTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pinned_commit = self.mkrepo(self.root / 'refs/sub', 'x')
        self.foreign_commit = self.mkrepo(self.root / 'foreign', 'foreign')
        (self.root / 'provenance').mkdir()
        (self.root / 'pinned.txt').write_bytes(b'pinned')
        (self.root / 'provenance/imports.json').write_text(json.dumps({'files': [
            {'path': 'pinned.txt', 'size': 6,
             'sha256': hashlib.sha256(b'pinned').hexdigest()}]}))
        self.sources = self.root / 'provenance/sources.json'
        # A hook or CI wrapper may export these; they name the foreign
        # repository, never the pinned source under refs/sub.
        self.hostile_env = {
            'GIT_DIR': str(self.root / 'foreign/.git'),
            'GIT_WORK_TREE': str(self.root / 'foreign'),
            'GIT_INDEX_FILE': str(self.root / 'foreign/.git/index'),
        }

    def mkrepo(self, path, content):
        path.mkdir(parents=True)

        def git(*args):
            return subprocess.check_output(
                ['git', '-C', str(path), *args], text=True).strip()

        git('init', '-q')
        git('config', 'user.email', 't@example.invalid')
        git('config', 'user.name', 't')
        (path / 'file').write_text(content)
        git('add', 'file')
        git('commit', '-q', '-m', 'one')
        return git('rev-parse', 'HEAD')

    def write_source(self, commit):
        self.sources.write_text(json.dumps(
            {'repositories': [{'path': 'refs/sub', 'commit': commit}]}))

    def test_inherited_git_dir_cannot_mask_a_modified_pinned_source(self):
        # The manifest pins the foreign HEAD and the pinned source is
        # modified: only git redirected to the foreign repository can
        # make this verify.
        (self.root / 'refs/sub/file').write_text('tampered')
        self.write_source(self.foreign_commit)
        with patch.dict('os.environ', self.hostile_env):
            with self.assertRaises(ValueError):
                verify_imports.verify(self.root)

    def test_clean_pin_passes_despite_inherited_git_dir(self):
        self.write_source(self.pinned_commit)
        with patch.dict('os.environ', self.hostile_env):
            with contextlib.redirect_stdout(io.StringIO()):
                verify_imports.verify(self.root)


if __name__ == '__main__':
    unittest.main()
