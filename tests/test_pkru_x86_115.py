import pathlib, sys, unittest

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


class PkruTests(unittest.TestCase):
    def test_decode_and_round_trip(self):
        self.assertEqual((dec([0x0F, 0x01, 0xEE]).op, dec([0x0F, 0x01, 0xEE]).size),
                         ("rdpkru", 3))
        self.assertEqual(dec([0x0F, 0x01, 0xEF]).op, "wrpkru")
        m = x86_115.Machine(None)
        m.regs[RCX] = 0
        m.regs[RDX] = 0xDEAD
        m.step(dec([0x0F, 0x01, 0xEE]))                          # rdpkru
        self.assertEqual((m.regs[RAX], m.regs[RDX]), (0, 0))     # EDX cleared
        m.regs[RAX] = 0x12345678
        m.regs[RDX] = 0
        m.cf = True
        m.step(dec([0x0F, 0x01, 0xEF]))                          # wrpkru
        m.regs[RAX] = 0
        m.regs[RDX] = 0xDEAD
        m.step(dec([0x0F, 0x01, 0xEE]))                          # rdpkru
        self.assertEqual((m.regs[RAX], m.regs[RDX]), (0x12345678, 0))
        self.assertTrue(m.cf)                                    # flags untouched

    def test_nonzero_ecx_edx_halt(self):
        m = x86_115.Machine(None)
        m.regs[RCX] = 1
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0x0F, 0x01, 0xEE]))
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0x0F, 0x01, 0xEF]))
        m.regs[RCX] = 0
        m.regs[RDX] = 1
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0x0F, 0x01, 0xEF]))

    def test_refusals(self):
        for raw in ([0xF3, 0x0F, 0x01, 0xEE], [0x66, 0x0F, 0x01, 0xEF],
                    [0xF2, 0x0F, 0x01, 0xEE]):
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
