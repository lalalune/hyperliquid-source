import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import oi_cap_predicate_115 as cap
import oi_fold_scale_115 as fold

MODULES = (cap, fold)

def run(mod, op, count, value=0x4000000000000000, of=True):
    m = mod.Machine(None)
    m.regs[mod.RAX] = value
    m.regs[mod.RBX] = 0x8000000000000000
    m.of = of
    if op in ("shld", "shrd"):
        row = mod.Insn(0x1000, 4, op, ("r", mod.RAX), ("r", mod.RBX), width=8, target=count)
    else:
        row = mod.Insn(0x1000, 4, op, ("r", mod.RAX), ("i", count), width=8)
    m.step(row)
    return m

class ShiftOfUndefCountGt1(unittest.TestCase):
    def test_multi_bit_shift_poisons_of(self):
        for mod in MODULES:
            for op in ("shl", "shr", "sar", "sal"):
                self.assertIsNone(run(mod, op, 2).of, (mod.__name__, op))
    def test_multi_bit_rotate_poisons_of(self):
        for mod in MODULES:
            for op in ("rol", "ror", "rcl", "rcr"):
                self.assertIsNone(run(mod, op, 3).of, (mod.__name__, op))
    def test_multi_bit_shld_shrd_poisons_of(self):
        for mod in MODULES:
            for op in ("shld", "shrd"):
                self.assertIsNone(run(mod, op, 2).of, (mod.__name__, op))
    def test_of_condition_halts_when_poisoned(self):
        for mod in MODULES:
            m = run(mod, "shl", 2)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(code)
    def test_count_one_and_zero_unchanged(self):
        for mod in MODULES:
            self.assertIs(run(mod, "sar", 1, value=0x8000000000000000).of, False)
            self.assertIs(run(mod, "shr", 1, value=0x8000000000000000).of, True)
            self.assertIs(run(mod, "shl", 0, of=True).of, True)
            self.assertIs(run(mod, "rol", 0, of=False).of, False)

if __name__ == "__main__":
    unittest.main()
