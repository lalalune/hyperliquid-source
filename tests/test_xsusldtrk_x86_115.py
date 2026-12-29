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


class XsusldtrkTests(unittest.TestCase):
    def test_decode_and_step_is_state_free(self):
        self.assertEqual((dec([0xF2, 0x0F, 0x01, 0xE8]).op,
                          dec([0xF2, 0x0F, 0x01, 0xE8]).size), ("xsusldtrk", 4))
        self.assertEqual(dec([0xF2, 0x0F, 0x01, 0xE9]).op, "xresldtrk")
        m = x86_115.Machine(None)
        m.regs[RAX] = 0x1234
        m.xmm[0] = 0x5678
        m.cf = m.zf = True
        before = (list(m.regs), list(m.xmm), m.cf, m.zf, m.sf, m.of, m.pf, m.af)
        m.step(dec([0xF2, 0x0F, 0x01, 0xE8]))                    # xsusldtrk
        m.step(dec([0xF2, 0x0F, 0x01, 0xE9]))                    # xresldtrk
        after = (list(m.regs), list(m.xmm), m.cf, m.zf, m.sf, m.of, m.pf, m.af)
        self.assertEqual(before, after)

    def test_refusals(self):
        for raw in ([0xF3, 0x0F, 0x01, 0xE8], [0x66, 0xF2, 0x0F, 0x01, 0xE9],
                    [0xF2, 0x0F, 0x01, 0xEA]):
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
