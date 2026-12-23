import hashlib
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-transport-literal-rodata'
SHARD = ROOT / 'research/data-windows/fp-transport-literal.json'
BINARY = ROOT / 'artifacts/node/115/hl-node'
REFS = ROOT / 'research/work-items/RE-012-node115-transport-data-references/references.tsv'


class TransportLiteralRodata(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads(SHARD.read_text())['data_windows']
        self.records = json.loads((PACKET / 'records.json').read_text())['records']
        self.payload = (PACKET / 'compiled.bin').read_bytes()

    def test_rows_match_records_and_payload(self):
        self.assertEqual(len(self.rows), len(self.records))
        self.assertTrue(self.rows)
        at = 0
        for row, rec in zip(self.rows, self.records):
            self.assertEqual(row['address'], int(rec['va'], 16))
            self.assertEqual(row['size'], rec['size'])
            self.assertEqual(row['component'], 'transport')
            self.assertNotIn('dependency', row)
            src = row['source']
            self.assertEqual(src['offset'], at)
            body = self.payload[at:at + src['length']]
            self.assertEqual(hashlib.sha256(body).hexdigest(), row['target_body_sha256'])
            self.assertEqual(body.decode('latin-1'), rec['text'])
            at += src['length']
        self.assertEqual(at, len(self.payload))

    def test_bytes_equal_target_and_extents_disjoint(self):
        if not BINARY.exists():
            self.skipTest('node 115 binary not present')
        blob = BINARY.read_bytes()
        last = 0
        for row in self.rows:
            a, n = row['address'], row['size']
            self.assertGreaterEqual(a, last)
            last = a + n
            self.assertEqual(hashlib.sha256(blob[a:a + n]).hexdigest(), row['target_body_sha256'])

    def test_each_literal_has_a_transport_consumer(self):
        refs = {}
        for line in REFS.read_text().splitlines()[1:]:
            f = line.split('\t')
            refs[int(f[0], 16)] = f
        for rec in self.records:
            a, n = int(rec['va'], 16), rec['size']
            hit = [f for t, f in refs.items() if a <= t < a + n]
            self.assertTrue(hit, rec['va'])
            self.assertTrue(all(f[4] == 'transport' for f in hit), rec['va'])

    def test_text_is_net_utils_source_text(self):
        src = '\n'.join(p.read_text(errors='replace') for p in sorted((ROOT / 'src/net-utils/src').rglob('*.rs')))
        for rec in self.records:
            runs = re.findall(r'[\x20-\x7e]{3,}', rec['text'])
            self.assertTrue(runs)
            for r in runs:
                self.assertIn(r, src, rec['va'])


if __name__ == '__main__':
    unittest.main()
