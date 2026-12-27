import os, struct, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import owner_tail_phases_115 as m

class TestSignedDouble(unittest.TestCase):
    def test_negative_i64(self):
        self.assertEqual(m._double_from_i64((1 << 64) - 8), -8.0)
        self.assertEqual(m._double_from_i64(8), 8.0)
    def test_prologue_negative(self):
        mem = m.Memory(); dest = mem.alloc(0x100)
        arg4 = {0x00: (1 << 64) - 8, 0x10: 0, 0x18: struct.unpack("<Q", struct.pack("<d", 2.0))[0],
                0x20: 0, 0x28: 0, 0x30: 0, 0x38: 0, 0x1BC: 0}
        options = {0x298: 0, 0x2A0: 0, 0x218: 0, 0x260: 0x1234, 0x220: 0, 0x1C8: 0}
        writes = m.prologue_helper(mem, dest, options, arg4)
        # (int)(-8.0 * 2.0) = -16; 8 * -16 as u32
        self.assertEqual(mem.read_u32(dest + 0x08), (-128) & 0xFFFFFFFF)
        self.assertIn((0x40, 0x1234), writes)

if __name__ == "__main__":
    unittest.main()
