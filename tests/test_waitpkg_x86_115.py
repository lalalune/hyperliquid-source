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


class WaitpkgTests(unittest.TestCase):
    def test_decode_forms(self):
        cases = (
            ([0xF3, 0x0F, 0xAE, 0xF0], "umonitor"),                # umonitor rax
            ([0xF3, 0x48, 0x0F, 0xAE, 0xF0], "umonitor"),          # umonitor rax
            ([0xF2, 0x0F, 0xAE, 0xF0], "umwait"),                  # umwait eax
            ([0x66, 0x0F, 0xAE, 0xF0], "tpause"),                  # tpause eax
        )
        for raw, op in cases:
            row = dec(raw)
            self.assertEqual((row.op, row.size), (op, len(raw)), raw)

    def test_step_clears_cf_only(self):
        m = x86_115.Machine(None)
        m.regs[RAX] = 0x1234
        m.cf = m.zf = m.sf = True
        m.step(dec([0xF3, 0x0F, 0xAE, 0xF0]))                     # umonitor rax
        self.assertTrue(m.cf and m.zf and m.sf)                   # flags untouched
        m.step(dec([0xF2, 0x0F, 0xAE, 0xF0]))                     # umwait eax
        self.assertFalse(m.cf)
        self.assertTrue(m.zf and m.sf)
        m.cf = True
        m.step(dec([0x66, 0x0F, 0xAE, 0xF0]))                     # tpause eax
        self.assertFalse(m.cf)
        self.assertEqual(m.regs[RAX], 0x1234)

    def test_refusals(self):
        for raw in ([0xF3, 0x0F, 0xAE, 0x30],                     # memory operand
                    [0xF2, 0xF3, 0x0F, 0xAE, 0xF0],               # two prefixes
                    [0xF3, 0x0F, 0xAE, 0xE0]):                    # /4
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
