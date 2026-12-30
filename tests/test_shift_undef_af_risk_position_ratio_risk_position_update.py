import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import risk_position_ratio115 as ratio
import risk_position_update115 as update

class ShiftUndefAf(unittest.TestCase):
    def check(self, mod):
        R = ("r", 0)
        def run(seq):
            m = mod.Machine(None)
            va = 0x1000
            for op, a, b in seq:
                m.step(mod.Insn(va, 4, op, a, b, width=8))
                va += 4
            return m
        # AF defined by add (0xF + 1 carries out of bit 3), poisoned by shl
        m = run([("mov", R, ("i", 0xF)), ("add", R, ("i", 1))])
        self.assertIs(m.af, True)
        m = run([("mov", R, ("i", 0xF)), ("add", R, ("i", 1)), ("shl", R, ("i", 1))])
        self.assertIsNone(m.af)
        # shr / sar poison too; sub defines AF (borrow into bit 4)
        for op in ("shr", "sar"):
            m = run([("mov", R, ("i", 0x10)), ("sub", R, ("i", 1)), (op, R, ("i", 2))])
            self.assertIsNone(m.af, op)
        m = run([("mov", R, ("i", 0x10)), ("sub", R, ("i", 1))])
        self.assertIs(m.af, True)
        # zero-count shift keeps AF
        m = run([("mov", R, ("i", 0xF)), ("add", R, ("i", 1)), ("shl", R, ("i", 0))])
        self.assertIs(m.af, True)
        # inc redefines AF after a shift poisoned it (0x3E inc: no bit-3 carry)
        m = run([("mov", R, ("i", 0x1F)), ("shl", R, ("i", 1)), ("inc", R, None)])
        self.assertIs(m.af, False)

    def test_risk_position_ratio(self):
        self.check(ratio)

    def test_risk_position_update(self):
        self.check(update)

if __name__ == "__main__":
    unittest.main()
