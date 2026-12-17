import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-evmkvs-decode-from-slice'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class EvmKvsDecodeFromSlice115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())['records'][0]
        self.assertEqual((rec['start'], rec['end']), (0x5821940, 0x5821a96))
        self.assertEqual((rec['equal_non_relocation_bytes'], rec['non_relocation_bytes']), (302, 302))
        self.assertEqual([f['target_field_destination'] for f in rec['relocations']],
                         ['0x5821150', '0x4e04cc0', '0x5825670', '0x938568', '0x4561ef', '0x451270', '0x64b0f20', '0x64df848', '0x57e1ab0', '0x63f0a50'])
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 342)

    def test_registered_once(self):
        shard = json.loads((ROOT / 'research/byte-windows/fp-serialization.json').read_text())
        hits = [w for w in shard['windows'] if w['target'] == 'node115' and w['start'] < 0x5821a96 and 0x5821940 < w['end']]
        self.assertEqual([w['id'] for w in hits], ['node115-fp-re005-evmkvs-decode-from-slice-5821940'])

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 0x5821940..0x5821a96 342 B, 308 raw-equal, 302/302 non-relocation bytes equal', out)


if __name__ == '__main__':
    unittest.main()
