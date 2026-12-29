import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class AdcxAdoxTests(unittest.TestCase):
    def test_adcx_uses_only_cf_and_preserves_other_flags(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0xFFFFFFFF
        m.regs[x86_115.RBX] = 1
        m.cf, m.of, m.zf, m.sf, m.pf = True, True, True, False, True
        m.step(dec([0x66, 0x0F, 0x38, 0xF6, 0xC3]))  # adcx eax, ebx
        self.assertEqual(m.regs[x86_115.RAX], 1)  # 0xFFFFFFFF + 1 + CF
        self.assertTrue(m.cf)
        self.assertTrue(m.of and m.zf and m.pf)
        self.assertFalse(m.sf)

    def test_adox_uses_only_of_and_preserves_cf(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0xFFFFFFFE
        m.regs[x86_115.RBX] = 1
        m.cf, m.of, m.zf = True, True, False
        m.step(dec([0xF3, 0x0F, 0x38, 0xF6, 0xC3]))  # adox eax, ebx
        self.assertEqual(m.regs[x86_115.RAX], 0)  # +1 +OF wraps, CF not read
        self.assertTrue(m.of)
        self.assertTrue(m.cf)  # preserved, not recomputed
        self.assertFalse(m.zf)

    def test_64bit_and_memory_source_and_zero_extension(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0xFFFFFFFFFFFFFFFF
        m.regs[x86_115.RBX] = 1
        m.cf = False
        m.step(dec([0x66, 0x48, 0x0F, 0x38, 0xF6, 0xC3]))  # adcx rax, rbx
        self.assertEqual(m.regs[x86_115.RAX], 0)
        self.assertTrue(m.cf)
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, (5).to_bytes(8, "little"))
        m.of = True
        m.step(dec([0xF3, 0x48, 0x0F, 0x38, 0xF6, 0x00]))  # adox rax, [rax]
        self.assertEqual(m.regs[x86_115.RAX], x86_115.HEAP_BASE + 6)
        self.assertFalse(m.of)
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1234567800000001
        m.regs[x86_115.RBX] = 1
        m.step(dec([0x66, 0x0F, 0x38, 0xF6, 0xC3]))  # adcx eax, ebx
        self.assertEqual(m.regs[x86_115.RAX], 2)

    def test_wrong_prefix_refused(self):
        for raw in ([0x0F, 0x38, 0xF6, 0xC3],          # plain: no such form
                    [0xF2, 0x0F, 0x38, 0xF6, 0xC3],    # F2 is not MULX here
                    [0x66, 0xF3, 0x0F, 0x38, 0xF6, 0xC3]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
