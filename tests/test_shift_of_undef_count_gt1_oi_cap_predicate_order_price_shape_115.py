import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import oi_cap_predicate_115 as m1
import order_price_shape_115 as m2

HL = ROOT / "artifacts" / "node" / "115" / "hl-node"

def machine(mod):
    return mod.Machine(mod.load_image(HL))

def shift(mod, op, count, value=0x4000000000000000):
    m = machine(mod)
    m.regs[mod.RAX] = value
    m.regs[mod.RBX] = 0x8000000000000000
    m.of = True
    if op in ("shld", "shrd"):
        row = mod.Insn(0, 1, op, ("r", mod.RAX), ("r", mod.RBX), width=8, target=count)
    else:
        row = mod.Insn(0, 1, op, ("r", mod.RAX), ("i", count), width=8)
    m.step(row)
    return m

class ShiftOfUndefCountGt1(unittest.TestCase):
    def check(self, mod):
        # Multi-bit shift: OF undefined (Intel SDM), must be poisoned,
        # and an OF-reading condition must halt instead of consuming
        # the invented False from set_logic.
        m = shift(mod, "shl", 2)
        self.assertIsNone(m.of)
        for code in (0, 1, 12, 13, 14, 15):
            with self.assertRaises(mod.Halt):
                m.condition(code)
        # Multi-bit rotate: OF undefined, must not stay stale True.
        m = shift(mod, "rol", 2)
        self.assertIsNone(m.of)
        # Multi-bit double shift: OF undefined.
        m = shift(mod, "shld", 2)
        self.assertIsNone(m.of)
        # Count 1 keeps the architecturally defined OF.
        m = shift(mod, "shl", 1)
        self.assertIsInstance(m.of, bool)
        m = shift(mod, "rol", 1)
        self.assertIsInstance(m.of, bool)
        # Count 0 preserves flags.
        m = shift(mod, "shl", 0)
        self.assertIs(m.of, True)

    def test_oi_cap_predicate(self):
        self.check(m1)

    def test_order_price_shape(self):
        self.check(m2)

    def test_pushf_halts_on_undefined_of(self):
        m = shift(m2, "shl", 2)
        m.regs[m2.RSP] = m2.STACK_TOP
        with self.assertRaises(m2.Halt):
            m.step(m2.Insn(0, 1, "pushf", width=8))

if __name__ == "__main__":
    unittest.main()
