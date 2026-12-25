import json
import unittest
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402
HERE = ROOT / 'research/work-items/RE-010-node115-signed-action-json'
SHARD = ROOT / 'research/byte-windows/fp-action-wire.json'


class SignedActionJson(unittest.TestCase):
    def test_replay(self):
        out = subprocess.run([sys.executable, str(HERE / 'rebuild.py')], capture_output=True, text=True, check=True, cwd=ROOT).stdout
        total = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(total['functions'], 2)
        self.assertEqual(total['bytes'], 890)
        self.assertEqual(total['checked_literals'], 12)
        self.assertEqual(total['negative_controls_failed_as_expected'], 4)
        self.assertEqual(total['distinct_bodies'], 1)

    def test_registered_windows_point_here(self):
        rel = str(HERE.relative_to(ROOT))
        rows = [unfilled(w) for w in json.loads(SHARD.read_text())['windows'] if w['start'] in (0x2d3dd50, 0x5923350)]
        mine = [w for w in rows if w['source']['path'].startswith(rel)]
        self.assertEqual(sorted(w['start'] for w in mine), [0x2d3dd50, 0x5923350])
        for w in mine:
            self.assertEqual(w['component'], 'action-wire')

    def test_pins(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for name in ('bodies.bin', 'comparison.json'):
            path = HERE / name
            self.assertEqual(reg['evidence_sha256'][str(path.relative_to(ROOT))], sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
