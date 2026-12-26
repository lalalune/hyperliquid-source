import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import node115_mutexes_reset as m

class CensusTail(unittest.TestCase):
    def test_call_in_final_five_bytes(self):
        text = bytearray(0x20)
        off = len(text) - 5
        base_va = 0x1419300
        text[off] = 0xE8
        struct.pack_into("<i", text, off + 1, m.DISP_START - (base_va + off + 5))
        e8_disp, e9_disp, e8_sweep, e9_sweep = m.e8_e9_census(bytes(text), base_va)
        self.assertEqual(e8_disp, {base_va + off})
        self.assertEqual((e9_disp, e8_sweep, e9_sweep), (set(), set(), set()))
    def test_earlier_jump_still_found(self):
        text = bytearray(0x20)
        base_va = 0x1419300
        text[0] = 0xE9
        struct.pack_into("<i", text, 1, 0x63A5BF0 - (base_va + 5))
        _, _, _, e9_sweep = m.e8_e9_census(bytes(text), base_va)
        self.assertEqual(e9_sweep, {base_va})

if __name__ == "__main__":
    unittest.main()
