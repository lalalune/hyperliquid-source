import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)

class ClacStacTests(unittest.TestCase):
    """CLAC/STAC (0F 01 CA/CB) were undecodable and EFLAGS.AC was unmodeled."""
    def machine(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RSP] = x86_115.STACK_TOP - 0x100
        return m
    def pushf_value(self, m):
        m.step(decode(bytes([0x9C])))  # pushf
        return m.memory.read(m.regs[x86_115.RSP], 8)
    def test_stac_clac_pushf_ac_bit(self):
        m = self.machine()
        self.assertEqual(self.pushf_value(m) & (1 << 18), 0)
        m.step(decode(bytes([0x0F, 0x01, 0xCB])))  # stac
        self.assertEqual(self.pushf_value(m) & (1 << 18), 1 << 18)
        m.step(decode(bytes([0x0F, 0x01, 0xCA])))  # clac
        self.assertEqual(self.pushf_value(m) & (1 << 18), 0)
    def test_popf_loads_ac(self):
        m = self.machine()
        m.push(1 << 18 | 1 << 1)
        m.step(decode(bytes([0x9D])))  # popf
        self.assertEqual(self.pushf_value(m) & (1 << 18), 1 << 18)
    def test_other_0f01_refused(self):
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0x0F, 0x01, 0xF8]))  # swapgs stays undecodable
if __name__ == "__main__": unittest.main()
