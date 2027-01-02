import json
import unittest
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-010-node115-user-outcome-settle'
SHARD = ROOT / 'research/byte-windows/fp-action-wire.json'


class UserOutcomeSettle(unittest.TestCase):
    def test_replay(self):
        out = subprocess.run([sys.executable, str(HERE / 'rebuild.py')], capture_output=True, text=True, check=True, cwd=ROOT).stdout
        total = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(total['functions'], 3)
        self.assertEqual(total['bytes'], 306)
        self.assertEqual(total['raw_equal'], 285)
        self.assertEqual(total['callee_extent_differs'], 3)
        self.assertEqual(total['negative_controls_failed_as_expected'], 6)
        self.assertEqual(total['distinct_bodies'], 1)

    def test_registered_windows_point_here(self):
        rel = str(HERE.relative_to(ROOT))
        def has_src(w):
            cur = w
            while isinstance(cur, dict):
                if cur.get('source', {}).get('path', '').startswith(rel):
                    return True
                cur = cur.get('prior_candidate')
            return False
        mine = [w for w in json.loads(SHARD.read_text(encoding='utf-8'))['windows'] if has_src(w)]
        self.assertEqual(sorted(w['start'] for w in mine), [0x28fbb90, 0x57a4430, 0x57a44a0])
        for w in mine:
            self.assertEqual(w['component'], 'action-wire')

    def test_pins(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))
        for name in ('bodies.bin', 'comparison.json'):
            path = HERE / name
            self.assertEqual(reg['evidence_sha256'][str(path.relative_to(ROOT))], sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
