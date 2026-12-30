import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class FldStiTests(unittest.TestCase):
    def machine(self, stack):
        m = x86_115.Machine(None)
        m.x87_stack = list(stack)
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.cf, m.zf, m.sf, m.of, m.pf = True, False, True, False, True
        return m

    def test_decode_all_indices(self):
        # FLD ST(i) is D9 C0+i for i in 0..7.
        for i in range(8):
            row = dec([0xD9, 0xC0 + i])
            self.assertEqual((row.op, row.size, row.target), ("fld", 2, i))

    def test_push_copy_of_sti(self):
        m = self.machine([1.5, 2.5, 3.5])  # top of stack is last
        m.step(dec([0xD9, 0xC2]))           # fld st(2): copy of 1.5
        self.assertEqual(m.x87_stack, [1.5, 2.5, 3.5, 1.5])
        m.step(dec([0xD9, 0xC0]))           # fld st(0): duplicate top
        self.assertEqual(m.x87_stack, [1.5, 2.5, 3.5, 1.5, 1.5])
        # Flags and general registers are untouched.
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)
        self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                         (True, False, True, False, True))

    def test_empty_source_and_overflow_halt(self):
        m = self.machine([1.5])
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0xD9, 0xC1]))       # fld st(1), only ST(0) live
        self.assertEqual(m.x87_stack, [1.5])
        full = self.machine([float(i) for i in range(8)])
        with self.assertRaises(x86_115.Halt):
            full.step(dec([0xD9, 0xC0]))    # no free x87 register
        self.assertEqual(len(full.x87_stack), 8)
        # Reserved D9 D1 stays undecodable.
        with self.assertRaises(x86_115.EvidenceError):
            dec([0xD9, 0xD1])

    def test_ignored_prefixes(self):
        # Legacy/REX prefixes carry no operand for FLD ST(i) and are
        # ignored by the hardware; they still count toward length.
        for raw in ([0x66, 0xD9, 0xC1], [0x48, 0xD9, 0xC1]):
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.target), ("fld", 3, 1))


if __name__ == "__main__":
    unittest.main()
