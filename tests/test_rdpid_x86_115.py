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


class RdpidTests(unittest.TestCase):
    def test_decode_and_step(self):
        cases = (
            ([0xF3, 0x0F, 0xC7, 0xF8], 4),                        # rdpid rax
            ([0xF3, 0x48, 0x0F, 0xC7, 0xF8], 5),                  # rdpid rax (REX.W)
            ([0xF3, 0x0F, 0xC7, 0xFA], 4),                        # rdpid rdx
            ([0xF3, 0x49, 0x0F, 0xC7, 0xF8], 5),                  # rdpid r8
        )
        for raw, size in cases:
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.width), ("rdpid", size, 8), raw)
        m = x86_115.Machine(None)
        m.regs[RAX] = 0xFFFFFFFFFFFFFFFF
        m.cf = True
        m.step(dec([0xF3, 0x0F, 0xC7, 0xF8]))
        self.assertEqual(m.regs[RAX], 0)
        self.assertTrue(m.cf)                                     # flags untouched
        m.tsc_aux = 0x1234
        m.step(dec([0xF3, 0x0F, 0xC7, 0xFA]))                    # rdpid rdx
        self.assertEqual(m.regs[RDX], 0x1234)

    def test_refusals(self):
        for raw in ([0xF2, 0x0F, 0xC7, 0xF8],                     # F2 form
                    [0xF3, 0x0F, 0xC7, 0x38],                     # memory operand
                    [0xF3, 0x0F, 0xC7, 0xF0]):                    # /6
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
