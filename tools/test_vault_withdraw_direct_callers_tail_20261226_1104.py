import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault_withdraw_gate_115 as m

class FakeImage:
    def __init__(self, base, text):
        self._base, self._text, self.starts = base, text, [base]
    def text_bytes(self):
        return self._base, self._text

class CensusTail(unittest.TestCase):
    def test_call_in_final_five_bytes(self):
        base, target = 0x1000, 0x2000
        text = bytearray(0x20)
        off = len(text) - 5
        text[off] = 0xE8
        struct.pack_into("<i", text, off + 1, target - (base + off + 5))
        rows = m.direct_callers(FakeImage(base, bytes(text)), (target,))
        self.assertEqual(rows, [("%#x" % (base + off), "call", "%#x" % target, "%#x" % base)])
    def test_earlier_jump_still_found(self):
        base, target = 0x1000, 0x2000
        text = bytearray(0x20)
        text[0] = 0xE9
        struct.pack_into("<i", text, 1, target - (base + 5))
        rows = m.direct_callers(FakeImage(base, bytes(text)), (target,))
        self.assertEqual(rows, [("%#x" % base, "jmp", "%#x" % target, "%#x" % base)])

if __name__ == "__main__":
    unittest.main()
