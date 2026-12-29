import pathlib, struct, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def dec(raw):
    return x86_115.decode(window(raw), 0)


RAX, RCX, RDX, RBX, RSP = 0, 1, 2, 3, 4
HEAP = x86_115.HEAP_BASE


class BlsiTests(unittest.TestCase):
    def test_decode_forms(self):
        cases = (([0xC4, 0xE2, 0x78, 0xF3, 0xDB], "blsi", 4),
                 ([0xC4, 0xE2, 0x78, 0xF3, 0xD3], "blsmsk", 4),
                 ([0xC4, 0xE2, 0x78, 0xF3, 0xCB], "blsr", 4),
                 ([0xC4, 0xE2, 0xF8, 0xF3, 0x1B], "blsi", 8),
                 ([0xC4, 0xC2, 0xB8, 0xF3, 0xC9], "blsr", 8))
        for raw, op, width in cases:
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.width), (op, len(raw), width), raw)

    def test_step_host_values(self):
        m = x86_115.Machine(None)
        m.regs[RBX] = 0x12345678
        m.step(dec([0xC4, 0xE2, 0x78, 0xF3, 0xDB]))        # blsi eax, ebx
        self.assertEqual(m.regs[RAX], 0x8)
        self.assertEqual((m.cf, m.zf), (False, False))
        m.step(dec([0xC4, 0xE2, 0x78, 0xF3, 0xD3]))        # blsmsk eax, ebx
        self.assertEqual(m.regs[RAX], 0xF)
        m.step(dec([0xC4, 0xE2, 0x78, 0xF3, 0xCB]))        # blsr eax, ebx
        self.assertEqual(m.regs[RAX], 0x12345670)
        self.assertIn("of", m.unsupported_flags)
        m.regs[RBX] = 0
        m.step(dec([0xC4, 0xE2, 0x78, 0xF3, 0xD3]))        # blsmsk eax, ebx (zero)
        self.assertEqual(m.regs[RAX], 0xFFFFFFFF)
        self.assertEqual((m.cf, m.zf), (True, False))
        m.step(dec([0xC4, 0xE2, 0x78, 0xF3, 0xCB]))        # blsr eax, ebx (zero)
        self.assertEqual(m.regs[RAX], 0)
        self.assertEqual((m.cf, m.zf), (True, True))
        m.regs[9] = 0x12345678
        m.step(dec([0xC4, 0xC2, 0xB8, 0xF3, 0xC9]))        # blsr r8, r9
        self.assertEqual(m.regs[8], 0x12345670)
        m.regs[RBX] = HEAP
        m.memory.write(HEAP, 8, 0x12345678)
        m.step(dec([0xC4, 0xE2, 0xF8, 0xF3, 0x1B]))        # blsi rax, [rbx]
        self.assertEqual(m.regs[RAX], 0x8)

    def test_refusals(self):
        for raw in ([0xC4, 0xE2, 0x79, 0xF3, 0xDB],        # pp != 00
                    [0xC4, 0xE2, 0x7C, 0xF3, 0xDB],        # L=1
                    [0xC4, 0xE1, 0x78, 0xF3, 0xDB],        # m-mmmm=1
                    [0xC4, 0xE2, 0x78, 0xF3, 0xC3]):       # /0
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
