import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
def bits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]

class AdoxAdcxTests(unittest.TestCase):
    """ADOX (F3 0F 38 F6, CF chain) and ADCX (66 0F 38 F6, OF chain) were undecodable."""
    def run_insn(self, data, dest, src, cf=False, of=False):
        m = x86_115.Machine(None); m.regs[0] = dest; m.regs[1] = src
        m.cf, m.of = cf, of; m.zf = m.sf = True
        m.step(decode(data)); return m
    def test_adox_uses_and_sets_cf_only(self):
        m = self.run_insn(bytes([0xF3, 0x48, 0x0F, 0x38, 0xF6, 0xC1]), (1 << 64) - 1, 1, cf=True, of=True)
        self.assertEqual(m.regs[0], 1)  # -1 + 1 + CF
        self.assertTrue(m.cf); self.assertTrue(m.of); self.assertTrue(m.zf); self.assertTrue(m.sf)
        m = self.run_insn(bytes([0xF3, 0x48, 0x0F, 0x38, 0xF6, 0xC1]), 5, 7, cf=False, of=True)
        self.assertEqual(m.regs[0], 12); self.assertFalse(m.cf); self.assertTrue(m.of)
    def test_adcx_uses_and_sets_of_only(self):
        m = self.run_insn(bytes([0x66, 0x48, 0x0F, 0x38, 0xF6, 0xC1]), (1 << 64) - 1, 0, cf=True, of=True)
        self.assertEqual(m.regs[0], 0)  # -1 + 0 + OF wraps
        self.assertTrue(m.of); self.assertTrue(m.cf); self.assertTrue(m.zf)
        m = self.run_insn(bytes([0x66, 0x48, 0x0F, 0x38, 0xF6, 0xC1]), 5, 7, cf=True, of=False)
        self.assertEqual(m.regs[0], 12); self.assertFalse(m.of); self.assertTrue(m.cf)
    def test_32bit_zero_extends_and_memory_source(self):
        m = self.run_insn(bytes([0xF3, 0x0F, 0x38, 0xF6, 0xC1]), 0xFFFFFFFF, 1, cf=False)
        self.assertEqual(m.regs[0], 0); self.assertTrue(m.cf)
        m = x86_115.Machine(None); m.regs[0] = 40; m.regs[x86_115.RBX] = x86_115.HEAP_BASE; m.of = True
        m.memory.put_bytes(x86_115.HEAP_BASE, (2).to_bytes(8, "little"))
        m.step(decode(bytes([0x66, 0x48, 0x0F, 0x38, 0xF6, 0x03])))  # adcx rax, [rbx]
        self.assertEqual(m.regs[0], 43)
if __name__ == "__main__": unittest.main()
