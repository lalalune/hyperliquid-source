'''Reason-12 cancel sweep 0x23e8000 narrowing packet in node 115 (issue 3915; partial, no window).'''
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-cancel-sweep-narrow'
BIN = ROOT / 'artifacts/node/115/hl-node'


class CancelSweepNarrow(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines():
            want, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_log_states_partial_result(self):
        log = (PACKET / 'offline.log').read_text(encoding='utf-8')
        self.assertIn('model sweep 1089 bytes', log)
        self.assertIn('normalized differing lines 15', log)
        self.assertIn('model cancel 708 bytes', log)

    @unittest.skipUnless(BIN.exists(), 'node 115 binary not present')
    def test_target_facts(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'narrow.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('target 0x23e8000 0x23e8446 1094 bytes 260 instructions', run.stdout)
        self.assertIn('normalized listing equal to 0x23e8000: True', run.stdout)


if __name__ == '__main__':
    unittest.main()
