import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
class MxcsrTests(unittest.TestCase):
    """LDMXCSR/STMXCSR (0F AE /2, /3) were undecodable and MXCSR state
    was not modeled at all."""
    def machine(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        return m
    def test_stmxcsr_stores_reset_value(self):
        m = self.machine()
        m.step(decode(bytes([0x0F, 0xAE, 0x18])))
        self.assertEqual(m.memory.read(x86_115.HEAP_BASE, 4), 0x1F80)
    def test_ldmxcsr_then_stmxcsr_round_trip(self):
        m = self.machine()
        m.memory.write(x86_115.HEAP_BASE, 4, 0x9FC0)
        m.step(decode(bytes([0x0F, 0xAE, 0x10])))
        m.memory.write(x86_115.HEAP_BASE + 8, 4, 0)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE + 8
        m.step(decode(bytes([0x0F, 0xAE, 0x18])))
        self.assertEqual(m.memory.read(x86_115.HEAP_BASE + 8, 4), 0x9FC0)
    def test_ldmxcsr_reserved_bits_refused(self):
        m = self.machine()
        m.memory.write(x86_115.HEAP_BASE, 4, 0x00010000)
        with self.assertRaises(x86_115.Halt):
            m.step(decode(bytes([0x0F, 0xAE, 0x10])))
        m.step(decode(bytes([0x0F, 0xAE, 0x18])))
        self.assertEqual(m.memory.read(x86_115.HEAP_BASE, 4), 0x1F80)
if __name__ == "__main__": unittest.main()
