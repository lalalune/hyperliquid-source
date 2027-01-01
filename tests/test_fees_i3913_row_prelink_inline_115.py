"""RE-004 issue 3913: replay the borrowed FeeRow writers and the second user_states sequence writer."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3913-fees-row-prelink-inline'


class FeesRowPrelinkInlineTests(unittest.TestCase):
    def test_manifest(self):
        rows = [line.split() for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        self.assertEqual({p.name for p in sorted(PACKET.iterdir())} - {'MANIFEST.sha256', '__pycache__'},
                         {name for _, name in rows})
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertEqual(out, (PACKET / 'offline.log').read_text())

    def test_controls_locate_the_guards(self):
        controls = json.loads((PACKET / 'records.json').read_text())['controls']
        self.assertEqual(controls['no hint, plain source against 0x28b6ee0'], [273, 274])
        self.assertEqual(controls['no hint, iter source against 0x3c1bd60'], [273, 274])
        self.assertEqual(controls['hint, iter source against 0x28b6ee0'], [497, 498])


if __name__ == '__main__':
    unittest.main()
