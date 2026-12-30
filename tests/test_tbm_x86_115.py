import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class TbmTests(unittest.TestCase):
    def test_all_forms_decode_and_step(self):
        # XOP map 9, dest eax (vvvv), src ebx (rm): opcode 01 /1-/7
        # and opcode 02 /1, /6. Source 0b1010 throughout.
        cases = [
            (0x01, 1, "blcfill", 0x0A & 0x0B),
            (0x01, 2, "blsfill", 0x0A | 0x09),
            (0x01, 3, "blcs", 0x0A | 0x0B),
            (0x01, 4, "tzmsk", ~0x0A & 0x09),
            (0x01, 5, "blcic", ~0x0A & 0x0B),
            (0x01, 6, "blsic", ~0x0A | 0x09),
            (0x01, 7, "t1mskc", ~0x0A | 0x0B),
            (0x02, 1, "blcmsk", 0x0A ^ 0x0B),
            (0x02, 6, "blci", 0x0A | ~0x0B),
        ]
        for opcode, subop, name, want in cases:
            raw = [0x8F, 0xE9, 0x78, opcode, 0xC0 | subop << 3 | 3]
            with self.subTest(name=name):
                row = x86_115.decode(window(raw), 0)
                self.assertEqual((row.op, row.size, row.width), (name, 5, 4))
                m = x86_115.Machine(None)
                m.regs[x86_115.RBX] = 0x0A
                m.step(row)
                self.assertEqual(m.regs[x86_115.RAX], want & 0xFFFFFFFF)
                self.assertFalse(m.of)
                self.assertEqual(m.zf, (want & 0xFFFFFFFF) == 0)

    def test_64bit_memory_source(self):
        # blcfill r8, [r9+rcx*4+16]: 8f c9 b8 01 4c 89 10
        m = x86_115.Machine(None)
        m.regs[x86_115.R9] = x86_115.HEAP_BASE
        m.regs[x86_115.RCX] = 0
        m.memory.put_bytes(x86_115.HEAP_BASE + 16,
                           (0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
        step(m, [0x8F, 0xC9, 0xB8, 0x01, 0x4C, 0x89, 0x10])
        self.assertEqual(m.regs[x86_115.R8], 0)  # x & (x+1), x = -1
        self.assertTrue(m.zf)

    def test_sibling_pop_unchanged(self):
        # Plain 8F /0 is still POP r/m64, not XOP (map field < 8).
        row = x86_115.decode(window([0x8F, 0xC0]), 0)
        self.assertEqual(row.op, "popm")


if __name__ == "__main__":
    unittest.main()
