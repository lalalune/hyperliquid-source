"""Replay the p11 serde_json Vec stride windows against node #115 (no build needed)."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-002-node115-p11-json-vec-strides'
SHARD = ROOT / 'research/byte-windows/dep-vendored-crates-p11.json'


class P11JsonVecStrides(unittest.TestCase):
    def test_replay(self):
        out = subprocess.run([sys.executable, str(HERE / 'rebuild.py')], capture_output=True, text=True, check=True).stdout
        total = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(total['functions'], 15)
        self.assertEqual(total['bytes'], 14610)
        self.assertEqual(total['negative_controls_failed_as_expected'], 30)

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
        records = json.loads((HERE / 'comparison.json').read_text(encoding='utf-8'))['records']
        self.assertEqual(sorted(w['start'] for w in mine), [r['start'] for r in records])
        for w in mine:
            self.assertEqual(w['dependency'], 'vendored-crates')

    def test_pins(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))
        for name in ('bodies.bin', 'comparison.json'):
            path = HERE / name
            self.assertEqual(reg['evidence_sha256'][str(path.relative_to(ROOT))], sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
