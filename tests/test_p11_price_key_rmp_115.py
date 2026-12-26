"""Replay the derived Serialize of the oracle price key enum over rmp_serde against node #115 (no build needed)."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-002-node115-p11-price-key-rmp'
SHARD = ROOT / 'research/byte-windows/fp-p11-price-key-rmp.json'


class P11PriceKeyRmp(unittest.TestCase):
    def test_replay(self):
        out = subprocess.run([sys.executable, str(HERE / 'rebuild.py')], capture_output=True, text=True, check=True).stdout
        total = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(total['functions'], 3)
        self.assertEqual(total['bytes'], 1977)
        self.assertEqual(total['raw_equal'], 1878)
        self.assertEqual(total['negative_controls_failed_as_expected'], 6)

    def test_registered_windows_point_here(self):
        rel = str(HERE.relative_to(ROOT))
        mine = []
        for w in json.loads(SHARD.read_text())['windows']:
            cur = w
            while isinstance(cur, dict):
                if cur.get('source', {}).get('path', '').startswith(rel):
                    mine.append(w)
                    break
                cur = cur.get('prior_candidate')
        records = json.loads((HERE / 'comparison.json').read_text())['records']
        self.assertEqual(sorted(w['start'] for w in mine), [r['start'] for r in records])
        for w in mine:
            self.assertEqual(w['component'], 'risk')

    def test_pins(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
        self.assertIn(str(SHARD.relative_to(ROOT)), reg['shards'])
        for name in ('bodies.bin', 'comparison.json'):
            path = HERE / name
            self.assertEqual(reg['evidence_sha256'][str(path.relative_to(ROOT))], sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
