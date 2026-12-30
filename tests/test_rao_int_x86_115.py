import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class RaoIntTests(unittest.TestCase):
    def machine(self, value):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, value.to_bytes(8, "little"))
        return m

    def test_aadd_and_prefix_variants_decode_and_step(self):
        # 0F38 FC AADD, 66 AAND, F2 AOR, F3 AXOR: m32, r32 (ebx=[rax]).
        cases = [
            ([0x0F, 0x38, 0xFC, 0x18], "aadd", 0x10, 0x03, 0x13),
            ([0x66, 0x0F, 0x38, 0xFC, 0x18], "aand", 0xF0, 0x3C, 0x30),
            ([0xF2, 0x0F, 0x38, 0xFC, 0x18], "aor", 0xF0, 0x0F, 0xFF),
            ([0xF3, 0x0F, 0x38, 0xFC, 0x18], "axor", 0xFF, 0x0F, 0xF0),
        ]
        for raw, name, before, src, want in cases:
            with self.subTest(name=name):
                row = x86_115.decode(window(raw), 0)
                self.assertEqual((row.op, row.size, row.width), (name, len(raw), 4))
                m = self.machine(before)
                m.regs[x86_115.RBX] = src
                m.cf = True
                m.step(row)
                self.assertEqual(m.memory.read(x86_115.HEAP_BASE, 4), want)
                self.assertTrue(m.cf)  # RAO-INT forms do not write flags

    def test_aadd_64bit_wraps(self):
        m = self.machine(0xFFFFFFFFFFFFFFFF)
        m.regs[x86_115.RBX] = 2
        step(m, [0x48, 0x0F, 0x38, 0xFC, 0x18])  # aadd [rax], rbx
        self.assertEqual(m.memory.read(x86_115.HEAP_BASE, 8), 1)

    def test_register_destination_rejected(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0x38, 0xFC, 0xD8]), 0)  # aadd eax, ebx

    def test_sibling_movbe_unchanged(self):
        m = self.machine(0x11223344)
        step(m, [0x0F, 0x38, 0xF0, 0x18])  # movbe ebx, [rax]
        self.assertEqual(m.regs[x86_115.RBX], 0x44332211)


if __name__ == "__main__":
    unittest.main()
