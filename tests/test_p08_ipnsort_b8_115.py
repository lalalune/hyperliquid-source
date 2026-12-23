"""Check the rebuilt unstable-sort entry (ipnsort) of 0xb8-byte rows against node 115 and the registry shard."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT/'research/work-items/RE-002-node115-p08-ipnsort-b8'


class IpnsortB8(unittest.TestCase):
    def run_script(self, name):
        out = subprocess.run([sys.executable, '-B', str(ITEM/name)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        return out.stdout

    def test_stored_body_still_equals_the_node(self):
        totals = json.loads(self.run_script('rebuild.py').strip().splitlines()[-1])
        self.assertEqual((totals['windows'], totals['bytes']), (1, 853))

    def test_shard_matches_records(self):
        self.run_script('register.py')

    def test_operands(self):
        record = json.loads((ITEM/'records.json').read_text())['records'][0]
        self.assertEqual((record['start'], record['end']), (0x5bd0a80, 0x5bd0dd5))
        self.assertEqual([o.get('destination') or o.get('imported') for o in record['operands']],
                         ['memcmp', 'memcmp', '0x5bd1040', 'memcmp'])

    def test_manifest(self):
        for line in (ITEM/'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
