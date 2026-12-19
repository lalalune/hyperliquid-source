import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-015-node115-info-api-order-render-owners'
MOVED = ['0x23db9b0', '0x23dbe90', '0x23de9f0', '0x23de360', '0x234e5f0', '0x236a2e0', '0x2427800', '0x2427470']


class InfoApiOrderRenderOwners115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        rows = [l.split(None, 1) for l in (PKT / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(rows), 4)
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PKT / rel.strip()).read_bytes()).hexdigest(), digest, rel)

    def test_binary_callers_reproduce(self) -> None:
        out = subprocess.run([sys.executable, '-B', str(PKT / 'owners.py')], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        live = {t['start']: t for t in json.loads(out)['targets']}
        kept = {t['start']: t for t in json.loads((PKT / 'observations.json').read_text())['targets']}
        self.assertEqual(sorted(live), sorted(kept))
        for start, t in kept.items():
            self.assertEqual([c[0] for c in live[start]['direct_callers']], [c[0] for c in t['direct_callers']], start)
        for start in MOVED:
            self.assertNotEqual(live[start]['registered_as'], 'info-api', start)
            self.assertEqual(len(kept[start]['anchors'].get('info-api', [])), 1, start)
            others = [k for k in kept[start]['anchors'] if k != 'info-api']
            self.assertIn('orderbook', others, start)
            self.assertGreaterEqual(len(others), 4, start)
        self.assertEqual(kept['0x58ec4f0']['registered_as'], 'orderbook')
        self.assertNotIn('info-api', kept['0x58ec4f0']['anchors'])


if __name__ == '__main__':
    unittest.main()
