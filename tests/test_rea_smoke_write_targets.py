"""Controls for REA smoke evidence write targets.

The evidence record is written in place after the artifact is
authenticated, so a symlinked or hardlinked output name must not
redirect that write onto the linked file (the pinned binary included).
Each spelling is exercised alone so neither refusal masks the other.
"""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import rea_smoke

EXPECTED = {'path': 'artifacts/node/115/hl-node', 'size': 6,
            'sha256': hashlib.sha256(b'pinned').hexdigest()}
EVIDENCE = json.dumps({
    'operation': 'inspect_rust_binary', 'evidence_id': 'ev-1',
    'normalized_result': {'artifact': {
        'sha256': EXPECTED['sha256'], 'bytes': EXPECTED['size']}}})


class ReaSmokeWriteTargetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'config').mkdir()
        (self.root / 'config/rea.json').write_text(json.dumps({
            'version': '7.2.0',
            'targets': {'115': 'artifacts/node/115/hl-node'}}))
        self.out = self.root / 'work/rea-smoke'
        self.out.mkdir(parents=True)
        self.target = self.out / 'node-115-rust.json'

    def run_main(self):
        runs = iter(['7.2.0', EVIDENCE])
        with mock.patch.object(rea_smoke, '_run',
                               lambda command: next(runs)), \
                mock.patch.object(rea_smoke, 'load_manifest',
                                  lambda root: {'files': [EXPECTED]}), \
                mock.patch.object(rea_smoke, 'check', lambda *a: None):
            rea_smoke.main(self.root)

    def test_symlinked_output_is_refused(self):
        outside = self.root / 'outside.txt'
        outside.write_text('pinned\n')
        self.target.symlink_to(outside)
        with self.assertRaisesRegex(SystemExit, 'not a plain file'):
            self.run_main()
        self.assertEqual(outside.read_text(), 'pinned\n')

    def test_hardlinked_output_is_refused(self):
        outside = self.root / 'outside.txt'
        outside.write_text('pinned\n')
        os.link(outside, self.target)
        with self.assertRaisesRegex(SystemExit, 'not a plain file'):
            self.run_main()
        self.assertEqual(outside.read_text(), 'pinned\n')

    def test_plain_output_still_writes(self):
        self.run_main()
        self.assertEqual(self.target.read_text(), EVIDENCE)


if __name__ == '__main__':
    unittest.main()
