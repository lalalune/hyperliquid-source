import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class CmpccxaddTests(unittest.TestCase):
    def machine(self, value):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, value.to_bytes(8, "little"))
        return m

    def test_cmpbexadd_taken_returns_old_and_sets_flags(self):
        # cmpbexadd [rax], ebx, ecx (VEX.66.0F38 E6): flags as
        # CMP [rax], ebx; CF=1 (5 < 7 unsigned) so ecx is added and
        # ebx receives the old memory value.
        m = self.machine(5)
        m.regs[x86_115.RBX] = 7
        m.regs[x86_115.RCX] = 10
        row = x86_115.decode(window([0xC4, 0xE2, 0x71, 0xE6, 0x18]), 0)
        self.assertEqual((row.op, row.size, row.cc), ("cmpccxadd", 5, 6))
        m.step(row)
        self.assertEqual(m.memory.read(x86_115.HEAP_BASE, 4), 15)
        self.assertEqual(m.regs[x86_115.RBX], 5)
        self.assertTrue(m.cf)
        self.assertFalse(m.zf)

    def test_cmpoxadd_not_taken_leaves_memory(self):
        # cmpoxadd [rax], ebx, ecx: 5 - 7 sets no OF, so no add, but
        # ebx still receives the old value and flags follow the CMP.
        m = self.machine(5)
        m.regs[x86_115.RBX] = 7
        m.regs[x86_115.RCX] = 10
        step(m, [0xC4, 0xE2, 0x71, 0xE0, 0x18])
        self.assertEqual(m.memory.read(x86_115.HEAP_BASE, 4), 5)
        self.assertEqual(m.regs[x86_115.RBX], 5)
        self.assertFalse(m.of)
        self.assertTrue(m.sf)

    def test_64bit_form(self):
        # cmpbexadd [rax], rbx, rcx (VEX.W=1).
        m = self.machine(0xFFFFFFFFFFFFFFFF)
        m.regs[x86_115.RBX] = 1
        m.regs[x86_115.RCX] = 2
        step(m, [0xC4, 0xE2, 0xF1, 0xE6, 0x18])
        # CMP -1, 1 unsigned: CF=0, not taken; rbx gets the old value.
        self.assertEqual(m.memory.read(x86_115.HEAP_BASE, 8),
                         0xFFFFFFFFFFFFFFFF)
        self.assertEqual(m.regs[x86_115.RBX], 0xFFFFFFFFFFFFFFFF)
        self.assertFalse(m.cf)

    def test_invalid_forms_rejected(self):
        for raw in ([0xC4, 0xE2, 0x71, 0xE6, 0xD8],   # register dest
                    [0xC4, 0xE2, 0x70, 0xE6, 0x18],   # pp != 66
                    [0xC4, 0xE1, 0x71, 0xE6, 0x18],   # map != 0F38
                    [0xC4, 0xE2, 0x75, 0xE6, 0x18]):  # VEX.L set
            with self.subTest(raw=raw):
                with self.assertRaises(x86_115.EvidenceError):
                    x86_115.decode(window(raw), 0)

    def test_sibling_mov_unchanged(self):
        m = x86_115.Machine(None)
        step(m, [0xB8, 0x2A, 0x00, 0x00, 0x00])  # mov eax, 42
        self.assertEqual(m.regs[x86_115.RAX], 42)


if __name__ == "__main__":
    unittest.main()
