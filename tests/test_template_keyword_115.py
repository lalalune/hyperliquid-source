import json
import unittest
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402
HERE = ROOT / 'research/work-items/RE-010-node115-template-keyword'
SHARD = ROOT / 'research/byte-windows/fp-action-wire.json'


class TemplateKeyword(unittest.TestCase):
    def test_replay(self):
        out = subprocess.run([sys.executable, str(HERE / 'rebuild.py')], capture_output=True, text=True, check=True, cwd=ROOT).stdout
        total = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(total['functions'], 1)
        self.assertEqual(total['bytes'], 358)
        self.assertEqual(total['raw_equal'], 346)
        self.assertEqual(total['checked_literals'], 1)
        self.assertEqual(total['negative_controls_failed_as_expected'], 2)

    def test_registered_window_points_here(self):
        rel = str(HERE.relative_to(ROOT))
        rows = [unfilled(w) for w in json.loads(SHARD.read_text())['windows'] if w['start'] in (0x44B8050,)]
        mine = [w for w in rows if w['source']['path'].startswith(rel)]
        self.assertEqual([(w['start'], w['end']) for w in mine], [(0x44b8050, 0x44b81b6)])
        self.assertEqual(mine[0]['component'], 'action-wire')

    def test_pins(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for name in ('bodies.bin', 'comparison.json'):
            path = HERE / name
            self.assertEqual(reg['evidence_sha256'][str(path.relative_to(ROOT))], sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
