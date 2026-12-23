import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-012-node115-consensus-recent-insert'
SHARD = ROOT / 'research/byte-windows/fp-consensus-recent-insert.json'


class ConsensusRecentInsert115Test(unittest.TestCase):
    def test_manifest(self):
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    def test_verifier_and_controls(self):
        run = subprocess.run([sys.executable, '-B', str(PKT / 'verify.py')], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        self.assertIn(run.stdout, (PKT / 'offline.log').read_text())
        self.assertIn('functions 2 of 2 bytes 1257', run.stdout)
        self.assertNotIn('wrong', run.stdout)

    def test_windows_are_the_records(self):
        shard = json.loads(SHARD.read_text())
        self.assertEqual(len(shard['windows']), 2)
        for w in shard['windows']:
            records = json.loads((ROOT / w['relocations']['path']).read_text())['records']
            r = records[w['relocations']['pointer'][1]]
            self.assertEqual((w['start'], w['end'], w['target_body_sha256']),
                             (r['start'], r['end'], r['target_body_sha256']))
            self.assertEqual(w['component'], 'consensus')
            self.assertNotIn('dependency', w)
        registry = json.loads((ROOT / 'research/byte-windows.json').read_text())
        self.assertIn(str(SHARD.relative_to(ROOT)), registry['shards'])

    def test_controls_logged(self):
        log = (PKT / 'offline.log').read_text()
        self.assertEqual(log.count('lands: False'), 6)
        self.assertNotIn('lands: True', log)


if __name__ == '__main__':
    unittest.main()
