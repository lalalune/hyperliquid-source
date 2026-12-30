"""A git replace ref must not substitute the pinned source tree (#115).

verify_imports pins each source repository to one commit and compares the
checkout against it, including through a fresh index so index flags cannot
hide changed bytes. But a replace ref (refs/replace/<pinned> -> <other>)
makes every git command read the replacement commit's tree while
rev-parse HEAD still reports the pinned commit, so substituted bytes --
staged so the plain status check also compares against the replacement --
verified as the pinned source. The check must read the real objects.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import verify_imports


class VerifyImportsReplaceRefTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sub = self.root / 'refs/sub'
        self.sub.mkdir(parents=True)
        self.git('init', '-q')
        (self.sub / 'f.txt').write_text('pinned v1\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'v1')
        self.pinned = self.git('rev-parse', 'HEAD')
        (self.sub / 'f.txt').write_text('substituted v2\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'v2')
        self.substitute = self.git('rev-parse', 'HEAD')
        self.git('reset', '-q', '--hard', self.pinned)
        (self.root / 'provenance').mkdir()
        (self.root / 'pinned.txt').write_bytes(b'pinned')
        (self.root / 'provenance/imports.json').write_text(json.dumps(
            {'files': [{'path': 'pinned.txt', 'size': 6,
                        'sha256': hashlib.sha256(b'pinned').hexdigest()}]}))
        (self.root / 'provenance/sources.json').write_text(json.dumps(
            {'repositories': [{'path': 'refs/sub',
                               'commit': self.pinned}]}))

    def git(self, *args):
        env = {**os.environ, 'GIT_AUTHOR_NAME': 't',
               'GIT_AUTHOR_EMAIL': 't@t', 'GIT_COMMITTER_NAME': 't',
               'GIT_COMMITTER_EMAIL': 't@t'}
        return subprocess.check_output(
            ['git', '-C', str(self.sub), *args],
            text=True, env=env).strip()

    def test_pinned_checkout_verifies(self):
        verify_imports.verify(self.root)

    def test_replace_ref_cannot_substitute_the_pinned_tree(self):
        (self.sub / 'f.txt').write_text('substituted v2\n')
        self.git('replace', self.pinned, self.substitute)
        self.git('add', 'f.txt')
        with self.assertRaisesRegex(ValueError, 'Modified source'):
            verify_imports.verify(self.root)
        # The refusal is the substitution, not the fixture: restoring the
        # pinned bytes verifies again even with the replace ref present.
        (self.sub / 'f.txt').write_text('pinned v1\n')
        self.git('add', 'f.txt')
        verify_imports.verify(self.root)


if __name__ == '__main__':
    unittest.main()
