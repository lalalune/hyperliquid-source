import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import node115_leaf_write_next as m

class CensusTail(unittest.TestCase):
    def test_call_in_final_five_bytes(self):
        text = bytearray(0x20)
        off = len(text) - 5
        va = m.TEXT_OFF + off + 0x1000
        text[off] = 0xE8
        struct.pack_into("<i", text, off + 1, 0x63EF640 - (va + 5))
        found = m.direct_entry_census(bytes(text), {"tls_helper": 0x63EF640})
        self.assertEqual(found, {"tls_helper": {"E8": [va], "E9": []}})
    def test_earlier_jump_still_found(self):
        text = bytearray(0x20)
        va = m.TEXT_OFF + 0x1000
        text[0] = 0xE9
        struct.pack_into("<i", text, 1, 0x63EF640 - (va + 5))
        found = m.direct_entry_census(bytes(text), {"tls_helper": 0x63EF640})
        self.assertEqual(found["tls_helper"]["E9"], [va])

if __name__ == "__main__":
    unittest.main()
