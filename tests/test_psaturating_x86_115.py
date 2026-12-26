import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
def run(opcode, left, right):
    m = x86_115.Machine(None); m.xmm[0] = left; m.xmm[1] = right
    m.step(decode(bytes([0x66, 0x0F, opcode, 0xC1]))); return m.xmm[0]
class SaturatingTests(unittest.TestCase):
    """Saturating packed add/sub (66 0F D8-DD/E8-E9/EC-ED) were undecodable."""
    def test_unsigned_byte_saturates_both_ways(self):
        self.assertEqual(run(0xDC, 0xFF01, 0x01FF) & 0xFFFF, 0xFFFF)  # PADDUSB: 1+255 and 255+2 both saturate
        self.assertEqual(run(0xD8, 0x0105, 0xFF03) & 0xFFFF, 0x0002)  # PSUBUSB: 5-3, 1-255 sat 0
    def test_signed_byte_saturates_both_ways(self):
        self.assertEqual(run(0xEC, 0x7F80, 0x0181) & 0xFFFF, 0x7F80)  # PADDSB: -128 + -127 saturates to -128; 127+1 saturates to 127
        self.assertEqual(run(0xE8, 0x807F, 0x7F80) & 0xFFFF, 0x807F)  # PSUBSB: 127-(-128) saturates to 127; -128-127 saturates to -128
    def test_word_forms_and_memory_source(self):
        self.assertEqual(run(0xDD, 0xFFFF0001, 0x0002FFFF) & 0xFFFFFFFF, 0xFFFFFFFF)
        self.assertEqual(run(0xE9, 0x80007FFF, 0x7FFF8000) & 0xFFFFFFFF, 0x80007FFF)
        m = x86_115.Machine(None); m.xmm[0] = 0x0102
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, (0xFF).to_bytes(16, "little"))
        m.step(decode(bytes([0x66, 0x0F, 0xDC, 0x00])))
        self.assertEqual(m.xmm[0] & 0xFFFF, 0x01FF)
if __name__ == "__main__": unittest.main()
