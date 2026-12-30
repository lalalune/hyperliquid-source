import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class FxchTests(unittest.TestCase):
    def machine(self, stack):
        m = x86_115.Machine(None)
        m.x87_stack = list(stack)
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.cf, m.zf, m.sf, m.of, m.pf = True, False, True, False, True
        return m

    def test_decode_all_indices(self):
        # FXCH ST(i) is D9 C8+i for i in 0..7.
        for i in range(8):
            row = dec([0xD9, 0xC8 + i])
            self.assertEqual((row.op, row.size, row.target), ("fxch", 2, i))

    def test_exchange_top_with_sti(self):
        m = self.machine([1.5, 2.5, 3.5])  # top of stack is last
        m.step(dec([0xD9, 0xCA]))           # fxch st(2)
        self.assertEqual(m.x87_stack, [3.5, 2.5, 1.5])
        m.step(dec([0xD9, 0xC9]))           # fxch st(1)
        self.assertEqual(m.x87_stack, [3.5, 1.5, 2.5])
        # FXCH ST(0) is a no-op; flags and GPRs are untouched.
        m.step(dec([0xD9, 0xC8]))
        self.assertEqual(m.x87_stack, [3.5, 1.5, 2.5])
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)
        self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                         (True, False, True, False, True))

    def test_underflow_halts_and_siblings_rejected(self):
        m = self.machine([1.5])
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0xD9, 0xC9]))       # fxch st(1), only ST(0) live
        self.assertEqual(m.x87_stack, [1.5])
        for raw in ([0xD9, 0xC0],           # fld st(0): not this change
                    [0xD9, 0xD0]):          # fnop: not this change
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)

    def test_ignored_prefixes(self):
        # Legacy/REX prefixes carry no operand for FXCH and are ignored
        # by the hardware; they still count toward instruction length.
        for raw in ([0x66, 0xD9, 0xC9], [0x48, 0xD9, 0xC9]):
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.target), ("fxch", 3, 1))


if __name__ == "__main__":
    unittest.main()
