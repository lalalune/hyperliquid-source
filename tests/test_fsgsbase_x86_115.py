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


class FsgsbaseTests(unittest.TestCase):
    def test_decode_forms(self):
        cases = (
            ([0xF3, 0x0F, 0xAE, 0xC0], "rdfsbase", 4, 4),        # rdfsbase eax
            ([0xF3, 0x48, 0x0F, 0xAE, 0xC0], "rdfsbase", 5, 8),  # rdfsbase rax
            ([0xF3, 0x48, 0x0F, 0xAE, 0xC8], "wrfsbase", 5, 8),  # wrfsbase rax
            ([0xF3, 0x0F, 0xAE, 0xD0], "rdgsbase", 4, 4),        # rdgsbase eax
            ([0xF3, 0x49, 0x0F, 0xAE, 0xD8], "wrgsbase", 5, 8),  # wrgsbase r8
        )
        for raw, op, size, width in cases:
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.width), (op, size, width), raw)

    def test_round_trip_and_widths(self):
        m = x86_115.Machine(None)
        m.step(dec([0xF3, 0x48, 0x0F, 0xAE, 0xC0]))              # rdfsbase rax
        self.assertEqual(m.regs[RAX], 0)
        m.regs[RAX] = 0x123456789ABCDEF0
        m.cf = True
        m.step(dec([0xF3, 0x48, 0x0F, 0xAE, 0xC8]))              # wrfsbase rax
        m.regs[RAX] = 0xFFFFFFFFFFFFFFFF
        m.step(dec([0xF3, 0x0F, 0xAE, 0xC0]))                    # rdfsbase eax
        self.assertEqual(m.regs[RAX], 0x9ABCDEF0)                # zero-extends
        m.regs[RCX] = 0x77
        m.step(dec([0xF3, 0x0F, 0xAE, 0xC9]))                    # wrfsbase ecx
        m.step(dec([0xF3, 0x48, 0x0F, 0xAE, 0xC0]))              # rdfsbase rax
        self.assertEqual(m.regs[RAX], 0x77)                      # upper half cleared
        self.assertTrue(m.cf)                                    # flags untouched
        m.regs[RBX] = 0x5555
        m.step(dec([0xF3, 0x48, 0x0F, 0xAE, 0xDB]))              # wrgsbase rbx
        m.step(dec([0xF3, 0x48, 0x0F, 0xAE, 0xC0]))              # rdfsbase rax
        self.assertEqual(m.regs[RAX], 0x77)                      # FS and GS separate
        m.step(dec([0xF3, 0x48, 0x0F, 0xAE, 0xD0]))              # rdgsbase rax
        self.assertEqual(m.regs[RAX], 0x5555)

    def test_refusals(self):
        for raw in ([0xF3, 0x0F, 0xAE, 0x00],                    # memory operand
                    [0x0F, 0xAE, 0xC0],                          # no F3
                    [0xF2, 0x0F, 0xAE, 0xC0],                    # F2 form
                    [0x66, 0xF3, 0x0F, 0xAE, 0xC0],              # 16-bit form
                    [0xF3, 0x0F, 0xAE, 0xE0]):                   # /4
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
