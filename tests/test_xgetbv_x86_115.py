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


class XgetbvTests(unittest.TestCase):
    def test_decode_and_step(self):
        self.assertEqual(dec([0x0F, 0x01, 0xD0]).op, "xgetbv")
        self.assertEqual(dec([0x0F, 0x01, 0xD1]).op, "xsetbv")
        m = x86_115.Machine(None)
        m.regs[RCX] = 0
        m.regs[RAX] = m.regs[RDX] = 0xFFFFFFFFFFFFFFFF
        m.step(dec([0x0F, 0x01, 0xD0]))                    # xgetbv
        self.assertEqual((m.regs[RDX], m.regs[RAX]), (0, 1))
        m.regs[RAX] = 0x7
        m.regs[RDX] = 0
        m.step(dec([0x0F, 0x01, 0xD1]))                    # xsetbv
        m.regs[RAX] = 0
        m.step(dec([0x0F, 0x01, 0xD0]))                    # xgetbv
        self.assertEqual((m.regs[RDX], m.regs[RAX]), (0, 7))
        m.regs[RCX] = 1
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0x0F, 0x01, 0xD0]))
        m.regs[RCX] = 0
        m.regs[RAX] = 0x6                                  # bit 0 clear
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0x0F, 0x01, 0xD1]))

    def test_refusals(self):
        with self.assertRaises(x86_115.EvidenceError):
            dec([0xF3, 0x0F, 0x01, 0xD0])


if __name__ == "__main__":
    unittest.main()
