"""Replay the p11 derived newtype Deserialize forwarder windows against node #115 (no build needed)."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-001-node115-p11-newtype-content-shims'
sys.path.insert(0, str(ROOT / 'tests'))
from replaced_rows import ReplacedRows  # noqa: E402
SHARD = ROOT / 'research/byte-windows/fp-p11-newtype-shims.json'


class P11NewtypeContentShims(unittest.TestCase):
    def test_replay(self):
        out = subprocess.run([sys.executable, str(HERE / 'rebuild.py')], capture_output=True, text=True, check=True).stdout
        total = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(total['functions'], 17)
        self.assertEqual(total['bytes'], 289)
        self.assertEqual(total['negative_controls_failed_as_expected'], 34)

    def test_registered_windows_point_here(self):
        rel = str(HERE.relative_to(ROOT))
        # A later packet may have filled the fields; the rows it replaced must be the ones of this packet.
        chain = ReplacedRows(ROOT, json.loads((ROOT / 'research/byte-windows.json').read_text()))
        ours = lambda w: w['source']['path'].startswith(rel)
        mine = [chain.pinned(w, ours) for w in json.loads(SHARD.read_text())['windows'] if any(map(ours, chain.chain(w, ())))]
        records = json.loads((HERE / 'comparison.json').read_text())['records']
        self.assertEqual(sorted(w['start'] for w in mine), [r['start'] for r in records])
        for w in mine:
            self.assertIn(w['component'], ('action-wire', 'bridge'))

    def test_pins(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for name in ('bodies.bin', 'comparison.json'):
            path = HERE / name
            self.assertEqual(reg['evidence_sha256'][str(path.relative_to(ROOT))], sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
