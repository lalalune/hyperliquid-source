import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import subtrait_groups as m

BODY = 0x1000

def run(raw):
    old = m.read
    m.read = lambda data, va, size: raw[:size]
    try:
        return m.glue_record(b"", {BODY: {"bytes": len(raw)}}, BODY)
    finally:
        m.read = old

class CensusTail(unittest.TestCase):
    def test_first_call_in_final_five_bytes(self):
        raw = bytearray(0x20)
        raw[0] = 0xBE
        struct.pack_into("<I", raw, 1, 0x20)
        off = len(raw) - 5
        raw[off] = 0xE8
        struct.pack_into("<i", raw, off + 1, 0x2000 - (BODY + off + 5))
        rec = run(bytes(raw))
        self.assertEqual(rec["first_call_target"], "0x2000")
        self.assertEqual(rec["dealloc_size"], 0x20)
    def test_size_immediate_in_final_five_bytes(self):
        raw = bytearray(0x20)
        off = len(raw) - 5
        raw[off] = 0xBE
        struct.pack_into("<I", raw, off + 1, 0x18)
        rec = run(bytes(raw))
        self.assertEqual(rec["dealloc_size"], 0x18)
        self.assertIsNone(rec["first_call_target"])

if __name__ == "__main__":
    unittest.main()
