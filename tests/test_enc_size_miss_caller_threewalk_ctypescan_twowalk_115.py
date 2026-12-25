import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_10site_threewalk as m10  # noqa: E402
import node115_lu_miss_caller_2site_ctypescan as m2  # noqa: E402
import node115_lu_miss_caller_6site_twowalk as m6  # noqa: E402


class TestEncSizeNotOverwritten(unittest.TestCase):
    def test_dwarf_enc_value_widths(self):
        for mod in (m10, m2, m6):
            self.assertEqual(mod.ENC_SIZE[0x00], 8, mod.__name__)
            self.assertEqual(mod.ENC_SIZE[0x02], 2, mod.__name__)
            self.assertEqual(mod.ENC_SIZE[0x03], 4, mod.__name__)
            self.assertEqual(mod.ENC_SIZE[0x0A], 2, mod.__name__)
            self.assertEqual(mod.ENC_SIZE[0x0B], 4, mod.__name__)
            self.assertEqual(mod.ENC_SIZE[0x0C], 8, mod.__name__)
            val, nxt = mod._enc_value(b"\x34\x12\x00\x00", 0, 0x02)
            self.assertEqual((val, nxt), (0x1234, 2), mod.__name__)
            val3, nxt3 = mod._enc_value(b"\x78\x56\x34\x12", 0, 0x03)
            self.assertEqual((val3, nxt3), (0x12345678, 4), mod.__name__)
            valc, nxtc = mod._enc_value(b"\xfe\xff\xff\xff\xff\xff\xff\xff", 0, 0x0C)
            self.assertEqual((valc, nxtc), (-2, 8), mod.__name__)


if __name__ == "__main__":
    unittest.main()
