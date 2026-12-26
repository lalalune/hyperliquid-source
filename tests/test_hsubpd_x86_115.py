import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
def bits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]

class HsubpdTests(unittest.TestCase):
    """HSUBPD (66 0F 7D) was undecodable; HADDPD-family PRs do not cover it."""
    def run_pd(self, left, right):
        m = x86_115.Machine(None); m.xmm[0] = left; m.xmm[1] = right
        m.step(decode(bytes([0x66, 0x0F, 0x7D, 0xC1]))); return m.xmm[0]
    def test_horizontal_subtract_both_operands(self):
        out = self.run_pd(bits(5.0) | bits(2.0) << 64, bits(10.0) | bits(1.0) << 64)
        self.assertEqual(out, bits(3.0) | bits(9.0) << 64)  # 5-2, 10-1
    def test_nan_rules_match_sse_arith(self):
        inf = 0x7FF0000000000000; snan = 0x7FF4000000000001
        out = self.run_pd(inf | inf << 64, snan | bits(1.0) << 64)
        self.assertEqual(out & ((1 << 64) - 1), 0xFFF8000000000000)  # inf-inf indefinite
        self.assertEqual(out >> 64, snan | (1 << 51))  # src low sNaN wins, quieted
    def test_memory_source(self):
        m = x86_115.Machine(None); m.xmm[0] = bits(7.0) | bits(3.0) << 64
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, (bits(8.0) | bits(8.0) << 64).to_bytes(16, "little"))
        m.step(decode(bytes([0x66, 0x0F, 0x7D, 0x00])))
        self.assertEqual(m.xmm[0], bits(4.0) | bits(0.0) << 64)
if __name__ == "__main__": unittest.main()
