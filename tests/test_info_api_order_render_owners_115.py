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
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-info-api-order-render-owners/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'locations.json', 'locations.py', 'observations.json', 'offline.log', 'owners.py'])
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


    def test_locations_reproduce(self) -> None:
        out = subprocess.run([sys.executable, '-B', str(PKT / 'locations.py')], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertEqual(json.loads(out), json.loads((PKT / 'locations.json').read_text()))
        by = {f['start']: f for f in json.loads(out)['functions']}
        for start in ['0x23db9b0', '0x23dbe90', '0x23de9f0', '0x23de360', '0x23ddd90', '0x58ec4f0']:
            self.assertEqual(set(by[start]['crates']), {'l1'}, start)
        for start in MOVED + ['0x58ec4f0']:
            self.assertNotIn('info_server', by[start]['crates'], start)
        self.assertEqual(by['0x514d080']['location_files'], by['0x2c7fd80']['location_files'])
        self.assertIn('info_server/src/f_types/position.rs', by['0x514d080']['location_files'])


if __name__ == '__main__':
    unittest.main()
