import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class MovqXmmMovmskpsTests(unittest.TestCase):
    def test_movq_xmm_from_xmm(self):
        m = x86_115.Machine(None)
        m.xmm[1] = 0x1122334455667788_99AABBCCDDEEFF00
        m.xmm[0] = (1 << 128) - 1
        row = x86_115.decode(window([0xF3, 0x0F, 0x7E, 0xC1]), 0)  # movq xmm0, xmm1
        self.assertEqual(row.op, "movq")
        m.step(row)
        # Low qword copied, upper qword zeroed.
        self.assertEqual(m.xmm[0], 0x99AABBCCDDEEFF00)

    def test_movq_xmm_from_general_register_unchanged(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x0123456789ABCDEF
        m.xmm[0] = (1 << 128) - 1
        step(m, [0x66, 0x48, 0x0F, 0x6E, 0xC0])  # movq xmm0, rax
        self.assertEqual(m.xmm[0], 0x0123456789ABCDEF)

    def test_movq_to_general_register_unchanged(self):
        m = x86_115.Machine(None)
        m.xmm[1] = 0x1122334455667788_99AABBCCDDEEFF00
        step(m, [0x66, 0x48, 0x0F, 0x7E, 0xC8])  # movq rax, xmm1
        self.assertEqual(m.regs[x86_115.RAX], 0x99AABBCCDDEEFF00)

    def test_movmskps_register_source(self):
        m = x86_115.Machine(None)
        m.xmm[1] = 0x80000000_00000000_80000000_00000000
        m.regs[x86_115.RAX] = (1 << 64) - 1
        step(m, [0x0F, 0x50, 0xC1])  # movmskps eax, xmm1
        self.assertEqual(m.regs[x86_115.RAX], 0b1010)

    def test_movmskps_memory_source_rejected(self):
        # 0F 50 /r is register-only; a memory ModRM is #UD, not a
        # sign-mask read from whichever XMM the base register names.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0x50, 0x00]), 0)  # movmskps eax, [rax]
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0x50, 0x08]), 0)  # movmskps eax, [rax] via rcx reg field


if __name__ == "__main__":
    unittest.main()
