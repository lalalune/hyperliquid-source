import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-peer-entry-decode'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class PeerEntryDecode115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())['records'][0]
        self.assertEqual((rec['start'], rec['end']), (0x5aaa460, 0x5aaa628))
        self.assertEqual((rec['equal_non_relocation_bytes'], rec['non_relocation_bytes']), (440, 440))
        self.assertEqual(len(rec['relocations']), 4)
        dests = {f['target_field_destination'] for f in rec['relocations']}
        self.assertTrue(dests == {'0x5821150', '0x5821340', '0x93a9f1', '0x4553c0'})
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 456)

    def test_registered_once(self):
        shard = json.loads((ROOT / 'research/byte-windows/fp-serialization.json').read_text())
        hits = [w for w in shard['windows'] if w['target'] == 'node115' and w['start'] < 0x5aaa628 and 0x5aaa460 < w['end']]
        self.assertEqual([w['id'] for w in hits], ['node115-fp-re005-peer-entry-decode-5aaa460'])

    def test_log_records_negatives(self):
        log = (PACKET / 'offline.log').read_text()
        self.assertIn('NEGATIVE codegen-units=1: 461 B', log)
        self.assertIn('NEGATIVE flat main.rs: 461 B', log)

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 0x5aaa460..0x5aaa628 456 B, 440 raw-equal, 440/440 non-relocation bytes equal', out)


if __name__ == '__main__':
    unittest.main()
