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


class VzeroupperTests(unittest.TestCase):
    def test_decode_and_step(self):
        self.assertEqual((dec([0xC5, 0xF8, 0x77]).op, dec([0xC5, 0xF8, 0x77]).size),
                         ("vzeroupper", 3))
        self.assertEqual(dec([0xC5, 0xFC, 0x77]).op, "vzeroall")
        m = x86_115.Machine(None)
        m.xmm = [0x1000 + i for i in range(16)]
        m.step(dec([0xC5, 0xF8, 0x77]))                          # vzeroupper
        self.assertEqual(m.xmm, [0x1000 + i for i in range(16)])  # low halves kept
        m.step(dec([0xC5, 0xFC, 0x77]))                          # vzeroall
        self.assertEqual(m.xmm, [0] * 16)

    def test_refusals(self):
        for raw in ([0xC5, 0xF9, 0x77],                          # pp != 00
                    [0xC5, 0xF0, 0x77],                          # vvvv != 1111
                    [0x66, 0xC5, 0xF8, 0x77],                    # legacy prefix
                    [0xC5, 0xF8, 0x78]):                         # wrong opcode
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
