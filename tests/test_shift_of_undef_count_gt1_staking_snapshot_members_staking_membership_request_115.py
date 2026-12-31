import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_snapshot_members115 as A
import staking_membership_request115 as B

class FakeMemory:
    def write(self, addr, count, value): pass
    def read(self, addr, count): return 0

def machine(mod):
    m = object.__new__(mod.Machine)
    m.regs = [0] * 16
    m.regs[mod.RSP] = mod.STACK_TOP - 0x100
    m.cf = m.zf = m.sf = m.pf = False
    m.of = True
    m.memory = FakeMemory()
    m.xmm = [0] * 16
    m.seen = set(); m.steps = 0
    return m

def step(mod, m, op, count, value=0x80000001, width=4):
    m.regs[mod.RAX] = value
    m.regs[mod.RBX] = 0x12345678
    row = mod.Insn(0, 1, op, ("r", mod.RAX), ("i", count), width, target=count)
    if op in ("shld", "shrd"):
        row.b = ("r", mod.RBX)
    return m.step(row)

class ShiftOfUndef(unittest.TestCase):
    def test_multi_bit_shl_poisons_of(self):
        for mod in (A, B):
            m = machine(mod); step(mod, m, "shl", 3)
            self.assertIsNone(m.of, mod.__name__)
    def test_multi_bit_shr_sar_poison_and_condition_halts(self):
        for mod in (A, B):
            for op in ("shr", "sar"):
                m = machine(mod); step(mod, m, op, 2, 0xF0000000)
                self.assertIsNone(m.of, (mod.__name__, op))
                with self.assertRaises(mod.Halt): m.condition(0)
                with self.assertRaises(mod.Halt): m.condition(12)
    def test_multi_bit_rotate_poisons_of(self):
        for mod in (A, B):
            for op in ("rol", "ror"):
                m = machine(mod); step(mod, m, op, 3)
                self.assertIsNone(m.of, (mod.__name__, op))
    def test_multi_bit_shld_shrd_poison_of(self):
        for mod in (A, B):
            for op in ("shld", "shrd"):
                m = machine(mod); step(mod, m, op, 3)
                self.assertIsNone(m.of, (mod.__name__, op))
    def test_count_one_defined_and_count_zero_preserves(self):
        for mod in (A, B):
            m = machine(mod); step(mod, m, "shl", 1, 0x40000000)
            self.assertIsNotNone(m.of, mod.__name__)
            m = machine(mod); step(mod, m, "sar", 1, 0x80000000)
            self.assertIsNotNone(m.of, mod.__name__)
            m = machine(mod); step(mod, m, "shl", 0)
            self.assertTrue(m.of, mod.__name__)
            m = machine(mod); step(mod, m, "rol", 1)
            self.assertIsNotNone(m.of, mod.__name__)
    def test_of_condition_codes_halt_non_of_ok(self):
        for mod in (A, B):
            m = machine(mod); step(mod, m, "shl", 4)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt): m.condition(code)
            self.assertIn(m.condition(2), (True, False))

if __name__ == "__main__":
    unittest.main()
