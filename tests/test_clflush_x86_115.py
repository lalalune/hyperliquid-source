import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
class ClflushTests(unittest.TestCase):
    """CLFLUSH/CLFLUSHOPT/CLWB (group 15) were undecodable; only the
    LFENCE/MFENCE/SFENCE register forms of 0F AE decoded."""
    def run_hint(self, data):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, bytes(range(64)))
        m.xmm[0] = 0x0123456789ABCDEFFEDCBA9876543210
        m.cf = True
        row = decode(data)
        m.step(row)
        self.assertEqual(m.memory.bytes_at(x86_115.HEAP_BASE, 64), bytes(range(64)))
        self.assertEqual(m.xmm[0], 0x0123456789ABCDEFFEDCBA9876543210)
        self.assertTrue(m.cf)
        return row
    def test_clflush_memory_hint(self):
        self.assertEqual(self.run_hint(bytes([0x0F, 0xAE, 0x38])).op, "clflush")
    def test_clflushopt_memory_hint(self):
        self.assertEqual(self.run_hint(bytes([0x66, 0x0F, 0xAE, 0x38])).op, "clflushopt")
    def test_clwb_memory_hint_with_displacement(self):
        row = self.run_hint(bytes([0x66, 0x0F, 0xAE, 0x70, 0x40]))
        self.assertEqual((row.op, row.size), ("clwb", 5))
if __name__ == "__main__": unittest.main()
