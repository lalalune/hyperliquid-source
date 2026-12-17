import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-abci-greeting-decode-from-slice'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class AbciGreetingDecodeFromSlice115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())['records'][0]
        self.assertEqual((rec['start'], rec['end']), (0x5821aa0, 0x5821f27))
        self.assertEqual((rec['equal_non_relocation_bytes'], rec['non_relocation_bytes']), (1067, 1067))
        self.assertEqual(len(rec['relocations']), 23)
        dests = {f['target_field_destination'] for f in rec['relocations']}
        self.assertTrue({'0x5821150', '0x5821250', '0x582b520', '0x57e2a70', '0x935bfc', '0x936692'} <= dests)
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 1159)

    def test_registered_once(self):
        shard = json.loads((ROOT / 'research/byte-windows/fp-serialization.json').read_text())
        hits = [w for w in shard['windows'] if w['target'] == 'node115' and w['start'] < 0x5821f27 and 0x5821aa0 < w['end']]
        self.assertEqual([w['id'] for w in hits], ['node115-fp-re005-abci-greeting-decode-from-slice-5821aa0'])

    def test_log_records_negatives(self):
        log = (PACKET / 'offline.log').read_text()
        self.assertIn('NEGATIVE codegen-units=1: 1161 B', log)
        self.assertIn('NEGATIVE read inline(always): 1145 B', log)

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 0x5821aa0..0x5821f27 1159 B, 1080 raw-equal, 1067/1067 non-relocation bytes equal', out)


if __name__ == '__main__':
    unittest.main()
