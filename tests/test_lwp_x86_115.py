import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class LwpTests(unittest.TestCase):
    def test_llwpcb_slwpcb_round_trip(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.cf = True
        step(m, [0x8F, 0xE9, 0xF8, 0x12, 0xC0])  # llwpcb rax
        self.assertEqual(m.regs[x86_115.RAX], 0)  # previous pointer
        self.assertEqual(m.lwpcb, x86_115.HEAP_BASE)
        self.assertTrue(m.cf)  # flags untouched
        step(m, [0x8F, 0xE9, 0xF8, 0x12, 0xCB])  # slwpcb rbx
        self.assertEqual(m.regs[x86_115.RBX], x86_115.HEAP_BASE)
        m.regs[x86_115.RAX] = 0
        step(m, [0x8F, 0xE9, 0xF8, 0x12, 0xC0])  # llwpcb rax (disable)
        self.assertEqual(m.regs[x86_115.RAX], x86_115.HEAP_BASE)
        self.assertEqual(m.lwpcb, 0)

    def test_lwpins_lwpval_disabled_are_nops(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.cf = True
        # lwpins eax, [rax], 1 / lwpval eax, [rax], 1 (imm32 follows)
        step(m, [0x8F, 0xEA, 0x78, 0x12, 0x00, 1, 0, 0, 0])
        self.assertFalse(m.cf)  # not enabled: no record, CF clear
        step(m, [0x8F, 0xEA, 0x78, 0x12, 0x08, 1, 0, 0, 0])
        row = x86_115.decode(window([0x8F, 0xEA, 0x78, 0x12, 0x00,
                                     1, 0, 0, 0]), 0)
        self.assertEqual((row.op, row.size), ("lwpins", 9))

    def test_lwpins_enabled_refused(self):
        m = x86_115.Machine(None)
        m.lwpcb = x86_115.HEAP_BASE
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        with self.assertRaises(x86_115.Halt):
            step(m, [0x8F, 0xEA, 0x78, 0x12, 0x00, 1, 0, 0, 0])


if __name__ == "__main__":
    unittest.main()
