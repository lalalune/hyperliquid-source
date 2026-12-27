import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_poll_shells_115 as poll

class FakeImg:
    def __init__(self, code):
        self.code = bytes(code).ljust(64, b"\x90")
    def byte(self, va): return self.code[va]
    def window(self, va, n=16): return self.code[va:va + n]
    def read(self, va, n): return self.code[va:va + n]

def dec(code):
    return poll.decode(bytes(code).ljust(64, b"\x90"), 0)

class PushPopRexwTests(unittest.TestCase):
    def test_66_rexw_push_r64(self):
        ins = dec([0x66, 0x48, 0x50])  # push rax (REX.W wins over 66h)
        self.assertEqual(ins.size, 8)
    def test_66_rexw_pop_r64(self):
        ins = dec([0x66, 0x48, 0x58])  # pop rax
        self.assertEqual(ins.size, 8)
    def test_66_rexw_push_imm32(self):
        ins = dec([0x66, 0x48, 0x68, 0x78, 0x56, 0x34, 0x12])  # push imm32
        self.assertEqual(ins.size, 8)
        self.assertEqual(ins.a, ("i", 0x12345678))
        self.assertEqual(len(ins.raw), 7)
    def test_controls_unchanged(self):
        self.assertEqual(dec([0x66, 0x50]).size, 2)   # push ax
        self.assertEqual(dec([0x50]).size, 8)          # push rax
        ins = dec([0x66, 0x68, 0x34, 0x12])             # push imm16
        self.assertEqual((ins.size, ins.a), (2, ("i", 0x1234)))

if __name__ == "__main__":
    unittest.main()
