import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import re014_funding_collect_115 as m

class FakeImage:
    def __init__(self, base, code):
        self._base, self._code = base, code
    def text_bytes(self):
        return self._base, self._code

def slot_call(code, base, off):
    code[off:off + 2] = b"\xff\x15"
    struct.pack_into("<i", code, off + 2, m.SLOT_PREMIUM - (base + off + 6))

class CensusTail(unittest.TestCase):
    def test_call_in_final_six_bytes(self):
        base = 0x1000
        code = bytearray(0x20)
        off = len(code) - 6
        slot_call(code, base, off)
        self.assertEqual(m.scan_call_sites(FakeImage(base, bytes(code))),
                         [(base + off, "premium")])
    def test_earlier_call_still_found(self):
        base = 0x1000
        code = bytearray(0x20)
        slot_call(code, base, 0)
        self.assertEqual(m.scan_call_sites(FakeImage(base, bytes(code))),
                         [(base, "premium")])

if __name__ == "__main__":
    unittest.main()
