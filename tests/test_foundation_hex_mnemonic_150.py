import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import foundation_millis as f
class T(unittest.TestCase):
    def test_respaced_second_byte_is_not_a_mnemonic(self):
        with self.assertRaises(ValueError):
            f.decode_export(' 1000: 90 cc\n', 0x1000, 0x1001, b'\x90')
    def test_real_mnemonic_row_ok(self):
        rows=f.decode_export(' 1000: 90                   nop\n', 0x1000, 0x1001, b'\x90')
        self.assertEqual(rows, {0x1000: b'\x90'})
if __name__=='__main__': unittest.main()
