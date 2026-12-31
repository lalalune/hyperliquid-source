import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import prune_user_states_115 as prune
import mid_market_order_builder_115 as mid

MODULES = (prune, mid)

def machine(mod):
    m = mod.Machine(None)
    m.regs[mod.RAX] = 0x4000000000000000
    m.regs[mod.RDX] = 0x2000000000000000
    m.of = True
    return m

def step(mod, m, op, count):
    # Immediate-count form: operand b is ("i", count); shld/shrd read row.target.
    m.step(mod.Insn(0, 4, op, ("r", mod.RAX), ("i", count) if op not in ("shld", "shrd") else ("r", mod.RDX), 8, target=count))

class ShiftOfUndefCountGt1(unittest.TestCase):
    def test_multi_bit_shift_poisons_of(self):
        for mod in MODULES:
            for op in ("shl", "shr", "sar"):
                m = machine(mod); step(mod, m, op, 3)
                self.assertIsNone(m.of, (mod.__name__, op))
    def test_multi_bit_rotate_poisons_of(self):
        for mod in MODULES:
            for op in ("rol", "ror", "rcl", "rcr"):
                m = machine(mod); step(mod, m, op, 3)
                self.assertIsNone(m.of, (mod.__name__, op))
    def test_multi_bit_shld_shrd_poisons_of(self):
        for mod in MODULES:
            for op in ("shld", "shrd"):
                m = machine(mod); step(mod, m, op, 3)
                self.assertIsNone(m.of, (mod.__name__, op))
    def test_of_condition_halts_when_poisoned(self):
        for mod in MODULES:
            m = machine(mod); step(mod, m, "shl", 3)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(code)
    def test_count_one_and_zero_unchanged(self):
        for mod in MODULES:
            m = machine(mod); step(mod, m, "sar", 1)
            self.assertIs(m.of, False, mod.__name__)  # SAR count 1 defines OF=False
            m = machine(mod); step(mod, m, "shl", 0)
            self.assertIs(m.of, True, mod.__name__)  # count 0 preserves flags
            m = machine(mod); step(mod, m, "rol", 0)
            self.assertIs(m.of, True, mod.__name__)

if __name__ == "__main__":
    unittest.main()
