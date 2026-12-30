import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import open_order_threshold_115 as oo
import fees_credit_distribution_115 as fees

class ShiftUndefAf(unittest.TestCase):
    def check(self, mod):
        def run(seq):
            insns = []
            va = 0x1000
            for op, ops in seq:
                insns.append(mod.Insn(va, 4, op, ops, 64, b""))
                va += 4
            insns.append(mod.Insn(va, 1, "ret", (), 64, b""))
            m = mod.Machine(None, insns)
            return m
        R = ("r", 0, 64)
        # AF defined by add (0xF + 1 carries out of bit 3), poisoned by shl
        m = run([("mov", (R, ("i", 0xF))), ("add", (R, ("i", 1))), ("shl", (R, ("i", 1)))])
        self.assertIsNone(m.af)  # AF undefined before any defining op
        m.run(0x1000); self.assertIsNone(m.af)
        # shr / sar poison too; sub redefines AF (borrow into bit 4)
        for op in ("shr", "sar"):
            m = run([("mov", (R, ("i", 0x10))), ("sub", (R, ("i", 1))), (op, (R, ("i", 2)))])
            m.run(0x1000); self.assertIsNone(m.af, op)
        m = run([("mov", (R, ("i", 0x10))), ("sub", (R, ("i", 1)))])
        m.run(0x1000); self.assertIs(m.af, True)
        # zero-count shift keeps AF
        m = run([("mov", (R, ("i", 0xF))), ("add", (R, ("i", 1))), ("shl", (R, ("i", 0)))])
        m.run(0x1000); self.assertIs(m.af, True)
        # logic ops + test poison AF (undefined per SDM)
        for op in ("and", "or", "xor", "test"):
            m = run([("mov", (R, ("i", 0xF))), ("add", (R, ("i", 1))), (op, (R, ("i", 0xFF)))])
            m.run(0x1000); self.assertIsNone(m.af, op)
        # inc redefines AF after a shift poisoned it
        m = run([("mov", (R, ("i", 0x1F))), ("shl", (R, ("i", 1))), ("inc", (R,))])
        m.run(0x1000); self.assertIs(m.af, False)  # 0x3E inc: no bit-3 carry

    def test_open_order_threshold(self):
        self.check(oo)

    def test_fees_credit_distribution(self):
        self.check(fees)

if __name__ == "__main__":
    unittest.main()
