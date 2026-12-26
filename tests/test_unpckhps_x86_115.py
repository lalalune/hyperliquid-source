import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
def lanes(*vals): return sum(v << (32 * i) for i, v in enumerate(vals))
class UnpckhpsTests(unittest.TestCase):
    """UNPCKHPS (0F 15) was undecodable; only the 66 UNPCKHPD form decoded."""
    def test_register_source_interleaves_high_dwords(self):
        m = x86_115.Machine(None)
        m.xmm[0] = lanes(1, 2, 3, 4); m.xmm[1] = lanes(5, 6, 7, 8)
        m.step(decode(bytes([0x0F, 0x15, 0xC1])))
        self.assertEqual(m.xmm[0], lanes(3, 7, 4, 8))
    def test_memory_source(self):
        m = x86_115.Machine(None)
        m.xmm[0] = lanes(0xA0, 0xA1, 0xA2, 0xA3)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, lanes(0xB0, 0xB1, 0xB2, 0xB3).to_bytes(16, "little"))
        m.step(decode(bytes([0x0F, 0x15, 0x00])))
        self.assertEqual(m.xmm[0], lanes(0xA2, 0xB2, 0xA3, 0xB3))
    def test_low_dwords_do_not_leak(self):
        m = x86_115.Machine(None)
        m.xmm[0] = lanes(0xFFFFFFFF, 0xFFFFFFFF, 0, 0)
        m.xmm[1] = lanes(0xFFFFFFFF, 0xFFFFFFFF, 0, 0)
        m.step(decode(bytes([0x0F, 0x15, 0xC1])))
        self.assertEqual(m.xmm[0], 0)
if __name__ == "__main__": unittest.main()
