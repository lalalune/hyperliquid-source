import json
import unittest
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-001-node115-l1map-debug-entries'
SHARD = ROOT / 'research/byte-windows/fp-foundation.json'


class L1MapDebugEntries(unittest.TestCase):
    def test_replay(self):
        out = subprocess.run([sys.executable, str(HERE / 'rebuild.py')], capture_output=True, text=True, check=True, cwd=ROOT).stdout
        total = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(total["functions"], 2)
        self.assertEqual(total["bytes"], 674)
        self.assertEqual(total["raw_equal"], 627)
        self.assertEqual(total["checked_literals"], 10)
        self.assertEqual(total['negative_controls_failed_as_expected'], 4)

    def test_registered_window_points_here(self):
        rel = str(HERE.relative_to(ROOT))
        rows = [w for w in json.loads(SHARD.read_text())['windows'] if w['id'].startswith('node115-l1map-debug-entries-')]
        mine = packet_rows(ROOT, rows, HERE.name)
        self.assertTrue(all(w['source']['path'].startswith(rel) for w in mine))
        self.assertEqual([(w['start'], w['end']) for w in mine], [(0x2e36800, 0x2e36951), (0x4e03d60, 0x4e03eb1)])
        self.assertEqual(mine[0]["component"], "foundation")

    def test_pins(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for name in ('bodies.bin', 'comparison.json'):
            path = HERE / name
            self.assertEqual(reg['evidence_sha256'][str(path.relative_to(ROOT))], sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
