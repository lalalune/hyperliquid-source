import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-box-record3-decode'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class BoxRecord3Decode115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())['records'][0]
        self.assertEqual((rec['start'], rec['end']), (0x4e05c10, 0x4e05dd8))
        self.assertEqual((rec['equal_non_relocation_bytes'], rec['non_relocation_bytes']), (420, 420))
        self.assertEqual(rec['raw_equal_bytes'], 423)
        self.assertEqual(len(rec['relocations']), 9)
        dests = [f['target_field_destination'] for f in rec['relocations']]
        self.assertEqual(dests.count('0x5968840'), 3)
        self.assertEqual(set(dests), {'0x5968840', '0x64df508', '0x64df480', '0x64df490'})
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 456)

    def test_already_registered_by_wave2(self):
        shard = json.loads((ROOT / 'research/byte-windows/fp-serialization.json').read_text())
        hits = [w for w in shard['windows'] if w['target'] == 'node115' and w['start'] < 0x4e05dd8 and 0x4e05c10 < w['end']]
        self.assertEqual([w['id'] for w in hits], ['node115-fp-i3907-ser-decode-box-arr3-struct2064-4e05c10'])
        rec = json.loads((PACKET / 'records.json').read_text())['records'][0]
        self.assertEqual(hits[0]['target_body_sha256'], rec['target_body_sha256'])

    def test_log_records_negatives(self):
        log = (PACKET / 'offline.log').read_text()
        self.assertIn('NEGATIVE codegen-units=1: 420 B', log)
        self.assertIn('NEGATIVE array literal inline: 443 B', log)

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 0x4e05c10..0x4e05dd8 456 B, 423 raw-equal, 420/420 non-relocation bytes equal', out)

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_destinations(self):
        out = subprocess.run([sys.executable, str(PACKET / 'destinations.py')],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('GOT 0x64df508: type 6 symbol memcpy', out)
        self.assertIn('node115-native-w3-tls-0315', out)
        self.assertIn('node115-reserve-failure-141e251', out)
        self.assertIn('node115-fp-re005-u8x2048-usize-pair-5968840', out)


if __name__ == '__main__':
    unittest.main()
