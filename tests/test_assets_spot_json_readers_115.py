"""Check the saved packet of spot and exchange state JSON readers of node #115: digests, windows, shard and offline replay."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-004-node115-spot-json-readers'
SHARD = ROOT / 'research/byte-windows/assets-spot-json-readers.json'
EXPECTED = (2, 19479, 18307)


class SpotJsonReaders115(unittest.TestCase):
    def test_manifest_and_lock(self):
        rows = [x.split('  ', 1) for x in (PKT / 'MANIFEST.sha256').read_text().splitlines()]
        have = {p.relative_to(PKT).as_posix() for p in sorted(PKT.rglob('*')) if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({p for _, p in rows}, have - {'MANIFEST.sha256'})
        for want, path in rows:
            self.assertEqual(hashlib.sha256((PKT / path).read_bytes()).hexdigest(), want, path)
        self.assertNotIn('registry+', (PKT / 'harness/Cargo.lock').read_text())

    def test_windows_and_shard(self):
        doc = json.loads((PKT / 'census.json').read_text())
        shard = json.loads(SHARD.read_text())['windows']
        self.assertEqual((doc['windows_total'], doc['bytes_total'], doc['raw_equal_bytes']), EXPECTED)
        def _unwrap(w, exp_sha):
            cur = w
            while cur['source']['body_sha256'] != exp_sha and 'prior_candidate' in cur:
                cur = cur['prior_candidate']
            return cur
        self.assertEqual([(w['start'], w['end'], w['component'], w['body_sha256']) for w in doc['windows']],
                         [(w['start'], w['end'], w['component'], _unwrap(w, e['body_sha256'])['source']['body_sha256']) for w, e in zip(shard, doc['windows'])])
        if (ROOT / 'artifacts/node/115/hl-node').is_file():
            out = subprocess.run([sys.executable, '-B', str(PKT / 'census.py'), '--verify'], capture_output=True,
                                 text=True, check=True).stdout
            self.assertIn('verified %d windows %d bytes %d raw-equal' % EXPECTED, out)

    def test_credited_once(self):
        sys.path.insert(0, str(ROOT / 'tools'))
        import byte_progress
        rows = byte_progress.load_registry(ROOT, 'research/byte-windows.json')['windows']
        for w in json.loads((PKT / 'census.json').read_text())['windows']:
            found = [r['id'] for r in rows if r.get('target') == 'node115' and r['start'] < w['end'] and w['start'] < r['end']]
            self.assertEqual(found, [f"node115-re004-spotjson-{w['start']:x}"])


if __name__ == '__main__':
    unittest.main()
