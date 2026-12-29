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


class RdtscTests(unittest.TestCase):
    def test_decode_and_step(self):
        self.assertEqual((dec([0x0F, 0x31]).op, dec([0x0F, 0x31]).size), ("rdtsc", 2))
        self.assertEqual((dec([0x0F, 0x01, 0xF9]).op, dec([0x0F, 0x01, 0xF9]).size), ("rdtscp", 3))
        m = x86_115.Machine(None)
        m.cf = True
        m.step(dec([0x0F, 0x31]))                          # rdtsc
        self.assertEqual((m.regs[RDX], m.regs[RAX]), (0, 0))
        m.step(dec([0x0F, 0x31]))                          # rdtsc again: monotonic
        self.assertEqual((m.regs[RDX], m.regs[RAX]), (0, 1))
        m.tsc = 0x123456789ABCDEF0
        m.tsc_aux = 0x77
        m.step(dec([0x0F, 0x01, 0xF9]))                    # rdtscp
        self.assertEqual((m.regs[RDX], m.regs[RAX], m.regs[RCX]), (0x12345678, 0x9ABCDEF0, 0x77))
        self.assertTrue(m.cf)                              # flags untouched

    def test_refusals(self):
        for raw in ([0xF3, 0x0F, 0x31], [0x66, 0x0F, 0x01, 0xF9]):
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
