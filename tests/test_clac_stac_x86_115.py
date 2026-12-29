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


class ClacStacTests(unittest.TestCase):
    def test_decode_and_step(self):
        self.assertEqual((dec([0x0F, 0x01, 0xCA]).op, dec([0x0F, 0x01, 0xCA]).size),
                         ("clac", 3))
        self.assertEqual(dec([0x0F, 0x01, 0xCB]).op, "stac")
        m = x86_115.Machine(None)
        self.assertFalse(m.ac)
        m.step(dec([0x0F, 0x01, 0xCB]))                          # stac
        self.assertTrue(m.ac)
        m.step(dec([0x0F, 0x01, 0xCA]))                          # clac
        self.assertFalse(m.ac)

    def test_pushf_popf_ac_bit(self):
        m = x86_115.Machine(None)
        m.regs[RSP] = HEAP + 0x100
        m.step(dec([0x0F, 0x01, 0xCB]))                          # stac
        m.step(dec([0x9C]))                                      # pushf
        value = m.memory.read(m.regs[RSP], 8)
        self.assertTrue(value >> 18 & 1)
        m.step(dec([0x0F, 0x01, 0xCA]))                          # clac
        m.step(dec([0x9D]))                                      # popf
        self.assertTrue(m.ac)                                    # AC restored
        # A 16-bit POPF loads only the low flags and leaves AC alone.
        m.regs[RSP] = HEAP + 0x100
        m.memory.write(HEAP + 0x100, 2, 0)
        m.step(dec([0x66, 0x9D]))                                # popf (16-bit)
        self.assertTrue(m.ac)

    def test_refusals(self):
        for raw in ([0xF3, 0x0F, 0x01, 0xCA], [0x66, 0x0F, 0x01, 0xCB],
                    [0xF2, 0x0F, 0x01, 0xCA]):
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
