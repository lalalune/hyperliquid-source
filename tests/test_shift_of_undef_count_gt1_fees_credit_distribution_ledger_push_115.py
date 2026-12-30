import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import fees_credit_distribution_115 as fees
import ledger_push_115 as ledger

def run_shift(mod, op, value, count, of=True):
    insns = [mod.Insn(0x1000, 4, op, (("r", 0, 64), ("i", count)), 64, b""),
             mod.Insn(0x1004, 1, "ret", (), 64, b"")]
    m = mod.Machine(None, insns); m.regs[0] = value; m.of = of
    m.run(0x1000)
    return m

class ShiftOfUndef(unittest.TestCase):
    def check(self, mod):
        # multi-bit shl: OF undefined, jo/jl must halt instead of reading stale True
        m = run_shift(mod, "shl", 0x4000000000000000, 3)
        self.assertIsNone(m.of)
        with self.assertRaises(mod.Unmodelled):
            m.cond("o")
        with self.assertRaises(mod.Unmodelled):
            m.cond("l")
        with self.assertRaises(mod.Unmodelled):
            m.cond("ge")
        # multi-bit sar likewise
        m = run_shift(mod, "sar", 0x8000000000000000, 5, of=False)
        self.assertIsNone(m.of)
        # count 1: OF defined (shr of negative -> OF True)
        m = run_shift(mod, "shr", 0x8000000000000000, 1, of=False)
        self.assertIs(m.of, True)
        self.assertTrue(m.cond("o"))
        # count 0: flags preserved
        m = run_shift(mod, "shl", 5, 0)
        self.assertIs(m.of, True)
    def test_fees_credit_distribution(self): self.check(fees)
    def test_ledger_push(self):
        self.check(ledger)
        # multi-bit rol: stale OF must not survive
        m = run_shift(ledger, "rol", 0x8000000000000001, 3)
        self.assertIsNone(m.of)
        # count-1 rol: OF defined
        m = run_shift(ledger, "rol", 0x8000000000000000, 1, of=False)
        self.assertIsNotNone(m.of)

if __name__ == "__main__":
    unittest.main()
