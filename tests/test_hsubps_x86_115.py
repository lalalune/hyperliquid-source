import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
def bits(v): return struct.unpack("<I", struct.pack("<f", v))[0]
def pack(*vs): return sum(bits(v) << (32 * i) for i, v in enumerate(vs))

class HsubpsTests(unittest.TestCase):
    """HSUBPS (F2 0F 7D) was undecodable; HSUBPD/HADDPS-family PRs do not cover it."""
    def run_ps(self, left, right):
        m = x86_115.Machine(None); m.xmm[0] = left; m.xmm[1] = right
        m.step(decode(bytes([0xF2, 0x0F, 0x7D, 0xC1]))); return m.xmm[0]
    def test_horizontal_subtract_both_operands(self):
        out = self.run_ps(pack(5.0, 2.0, 7.0, 3.0), pack(10.0, 1.0, 8.0, 8.0))
        self.assertEqual(out, pack(3.0, 9.0, 4.0, 0.0))
    def test_nan_rules(self):
        inf = 0x7F800000; snan = 0x7FA00001
        out = self.run_ps(inf | inf << 32 | bits(1.0) << 64 | bits(1.0) << 96,
                          snan | bits(1.0) << 32 | bits(2.0) << 64 | bits(2.0) << 96)
        self.assertEqual(out & 0xFFFFFFFF, 0xFFC00000)  # inf-inf indefinite
        self.assertEqual((out >> 32) & 0xFFFFFFFF, snan | (1 << 22))  # src sNaN wins, quieted
        self.assertEqual(out >> 64, pack(0.0, 0.0))
    def test_memory_source(self):
        m = x86_115.Machine(None); m.xmm[0] = pack(7.0, 3.0, 9.0, 4.0)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, pack(8.0, 8.0, 1.0, 2.0).to_bytes(16, "little"))
        m.step(decode(bytes([0xF2, 0x0F, 0x7D, 0x00])))
        self.assertEqual(m.xmm[0], pack(4.0, 0.0, 5.0, -1.0))
if __name__ == "__main__": unittest.main()
