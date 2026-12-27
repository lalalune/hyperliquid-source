"""rea.target() must not authenticate artifact bytes outside the repo."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import rea

RELATIVE = 'artifacts/node/115/hl-node'
PAYLOAD = b'node-bytes'


class TargetSymlinkEscapeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / 'repo'
        (self.root / 'provenance').mkdir(parents=True)
        (self.root / 'artifacts/node/115').mkdir(parents=True)
        (self.root / 'provenance/artifacts.json').write_text(json.dumps({
            'files': [{'path': RELATIVE, 'size': len(PAYLOAD),
                       'sha256': hashlib.sha256(PAYLOAD).hexdigest()}]}))
        self.outside = base / 'outside-node'
        self.outside.write_bytes(PAYLOAD)
        self.old_root, self.old_config = rea.ROOT, rea.CONFIG
        rea.ROOT = self.root
        rea.CONFIG = {'provider': 'ghidra', 'targets': {'115': RELATIVE}}
        self.addCleanup(setattr, rea, 'ROOT', self.old_root)
        self.addCleanup(setattr, rea, 'CONFIG', self.old_config)

    def test_symlink_to_outside_bytes_is_refused(self):
        # artifacts._contained_path refuses this spelling for fetch and
        # verify: a symlinked artifact must not authenticate bytes the
        # repository does not hold. target() joined ROOT / relative
        # directly, so the same link resolved and returned a row.
        try:
            (self.root / RELATIVE).symlink_to(self.outside)
        except OSError:
            self.skipTest('symlinks unavailable')
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            rea.target('115')

    def test_real_artifact_still_resolves(self):
        (self.root / RELATIVE).write_bytes(PAYLOAD)
        row = rea.target('115')
        self.assertEqual(row['path'], str(self.root / RELATIVE))
        self.assertEqual(row['sha256'],
                         hashlib.sha256(PAYLOAD).hexdigest())


if __name__ == '__main__':
    unittest.main()
