import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import open_order_threshold_115 as oot
import twap_finish_115 as tw

class ShiftOfUndefCountGt1(unittest.TestCase):
    def test_open_order_threshold(self):
        def run(op, value, count, of=True):
            insns = [oot.Insn(0x1000, 4, op, (("r", 0, 64), ("i", count)), 64, b""),
                     oot.Insn(0x1004, 1, "ret", (), 64, b"")]
            m = oot.Machine(None, insns)
            m.regs[0] = value; m.of = of
            m.run(0x1000)
            return m
        for op in ("shl", "shr", "sar"):
            m = run(op, 0x8000000000000000, 3)
            self.assertIsNone(m.of, op)
            for name in ("o", "no", "l", "ge", "le", "g"):
                with self.assertRaises(oot.Unmodelled):
                    m.cond(name)
        m = run("shl", 0x4000000000000000, 1, of=False)
        self.assertTrue(m.of)  # count 1: OF defined (sign != CF)
        self.assertTrue(m.cond("o"))
        m = run("shl", 0x1234, 0, of=True)
        self.assertTrue(m.of)  # count 0: flags preserved

    def test_twap_finish(self):
        def step(op, value, count, of=True):
            m = tw.Machine.__new__(tw.Machine)
            m.regs = [0] * 16; m.regs[0] = value
            m.cf = m.zf = m.sf = m.pf = False; m.of = of
            m.step(tw.Insn(0x1000, 4, op, ("r", 0), ("i", count), width=8))
            return m
        for op in ("shl", "shr", "sar", "rol", "ror", "rcl", "rcr"):
            m = step(op, 0x8000000000000000, 3)
            self.assertIsNone(m.of, op)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(tw.Halt):
                    m.condition(code)
        m = step("shl", 0x4000000000000000, 1, of=False)
        self.assertTrue(m.of)
        self.assertTrue(m.condition(0))
        m = step("shl", 0x1234, 0, of=True)
        self.assertTrue(m.of)

if __name__ == "__main__":
    unittest.main()
