import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


LOW = 0x0123456789ABCDEF
HIGH = 0xFEDCBA9876543210


class MovqD6GprDestTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.xmm[0] = HIGH << 64 | LOW
        m.xmm[1] = HIGH << 64 | LOW
        return m

    def test_movq_rax_xmm0(self):
        # 66 48 0F D6 C0 is movq rax, xmm0: the mod=3 r/m operand is
        # the general register RAX, not xmm0. It used to decode the
        # destination as ("x", 0) and crash in put()/address().
        m = self.machine()
        step(m, [0x66, 0x48, 0x0F, 0xD6, 0xC0])
        self.assertEqual(m.regs[x86_115.RAX], LOW)
        self.assertEqual(m.xmm[0], HIGH << 64 | LOW)

    def test_movq_r8_xmm1_rex_b_and_reg(self):
        # 66 49 0F D6 C8 is movq r8, xmm1 (REX.W+B, reg field 1).
        m = self.machine()
        step(m, [0x66, 0x49, 0x0F, 0xD6, 0xC8])
        self.assertEqual(m.regs[x86_115.R8], LOW)

    def test_movq_memory_store_unchanged(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0xD6, 0x08])  # movq [rax], xmm1
        self.assertEqual(m.memory.read(x86_115.HEAP_BASE, 8), LOW)

    def test_movq_xmm_xmm_f3_unchanged(self):
        # F3 0F 7E C1 is movq xmm0, xmm1 (low qword, high zeroed);
        # that register form must keep decoding as XMM.
        m = self.machine()
        m.xmm[0] = 0
        step(m, [0xF3, 0x0F, 0x7E, 0xC1])
        self.assertEqual(m.xmm[0], LOW)


if __name__ == "__main__":
    unittest.main()
