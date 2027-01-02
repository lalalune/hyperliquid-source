import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-u64-key32-decode-from-slice'
TARGET = ROOT / 'artifacts/node/115/hl-node'
START, END = 0x5821720, 0x5821933


class U64Key32DecodeFromSlice115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))['records'][0]
        self.assertEqual((rec['start'], rec['end']), (START, END))
        self.assertEqual((rec['equal_non_relocation_bytes'], rec['non_relocation_bytes']), (519, 519))
        self.assertEqual([f['target_field_destination'] for f in rec['relocations']], ['0x5821250', '0x64b0f20', '0x64df848'])
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 531)

    def test_registered_once(self):
        hits = [w['id'] for w in load_registry(ROOT)['windows']
                if w.get('target') == 'node115' and w['start'] < END and START < w['end']]
        self.assertEqual(hits, ['node115-fp-re005-u64-key32-decode-from-slice-5821720'])

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 0x5821720..0x5821933 531 B, 521 raw-equal, 519/519 non-relocation bytes equal', out)
        self.assertIn('Location 0x64b0f20 = z_forks/bincode-fork/src/lib.rs:171:22', out)


if __name__ == '__main__':
    unittest.main()
