import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import node115_leaf_write_class as m

class CensusTail(unittest.TestCase):
    def test_call_in_final_five_bytes(self):
        # E8 at hi-5 (ends exactly at hi) targeting 0x2000; va = off+0x1000.
        data = bytearray(0x20)
        off = len(data) - 5
        data[off] = 0xE8
        struct.pack_into("<i", data, off + 1, 0x2000 - (off + 0x1000 + 5))
        found = m.direct_entry_census(bytes(data), 0, len(data), {"t": 0x2000})
        self.assertEqual(found, {"t": {"E8": [off + 0x1000], "E9": []}})
    def test_earlier_jump_still_found(self):
        data = bytearray(0x20)
        data[0] = 0xE9
        struct.pack_into("<i", data, 1, 0x2000 - (0x1000 + 5))
        found = m.direct_entry_census(bytes(data), 0, len(data), {"t": 0x2000})
        self.assertEqual(found["t"]["E9"], [0x1000])

if __name__ == "__main__":
    unittest.main()
