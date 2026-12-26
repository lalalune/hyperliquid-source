"""RE-001-i3929-small-listed-bodies: saved bodies, operands and registry rows against node #115."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3929-small-listed-bodies'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402
from packet_files import measure  # noqa: E402


class SmallListedBodies(unittest.TestCase):
    def test_saved_files(self):
        out = subprocess.run([sys.executable, '-B', PACKET / 'verify.py'], cwd=ROOT, check=True, capture_output=True, text=True)
        self.assertEqual(out.stdout, (PACKET / 'offline.log').read_text())

    def test_registered(self):
        want = {0x15d86b0: 114, 0x59450a0: 3, 0x2330440: 5}
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115' and w['start'] in want}
        self.assertEqual({k: w['end'] - w['start'] for k, w in rows.items()}, want)
        for row in rows.values():
            self.assertTrue(measure(row)['relocation_qualified'], row['id'])


if __name__ == '__main__':
    unittest.main()
