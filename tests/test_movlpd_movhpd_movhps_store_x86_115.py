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
MEM = 0x1122334455667788


class MovlpdMovhpdMovhpsStoreTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.write(x86_115.HEAP_BASE, 8, MEM)
        m.xmm[0] = HIGH << 64 | LOW
        m.xmm[1] = HIGH << 64 | LOW
        return m

    def test_movlpd_load_keeps_high_qword(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0x12, 0x00])  # movlpd xmm0, [rax]
        self.assertEqual(m.xmm[0], HIGH << 64 | MEM)

    def test_movhpd_load_keeps_low_qword(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0x16, 0x00])  # movhpd xmm0, [rax]
        self.assertEqual(m.xmm[0], MEM << 64 | LOW)

    def test_movhps_store_writes_high_qword(self):
        m = self.machine()
        step(m, [0x0F, 0x17, 0x08])  # movhps [rax], xmm1
        self.assertEqual(m.memory.read(x86_115.HEAP_BASE, 8), HIGH)

    def test_movhpd_store_writes_high_qword(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0x17, 0x08])  # movhpd [rax], xmm1
        self.assertEqual(m.memory.read(x86_115.HEAP_BASE, 8), HIGH)

    def test_register_forms_rejected(self):
        # 66 0F 12/16 and 0F 17 / 66 0F 17 are memory-only; the plain
        # register forms of 0F 12/16 are MOVHLPS/MOVLHPS instead.
        for raw in ([0x66, 0x0F, 0x12, 0xC1], [0x66, 0x0F, 0x16, 0xC1],
                    [0x0F, 0x17, 0xC1], [0x66, 0x0F, 0x17, 0xC1]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)

    def test_plain_register_forms_unchanged(self):
        m = self.machine()
        step(m, [0x0F, 0x12, 0xC1])  # movhlps xmm0, xmm1
        self.assertEqual(m.xmm[0], HIGH << 64 | HIGH)
        m = self.machine()
        step(m, [0x0F, 0x16, 0xC1])  # movlhps xmm0, xmm1
        self.assertEqual(m.xmm[0], LOW << 64 | LOW)


if __name__ == "__main__":
    unittest.main()
