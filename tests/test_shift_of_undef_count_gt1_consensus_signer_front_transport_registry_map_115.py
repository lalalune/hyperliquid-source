import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import consensus_signer_front_115 as signer
import transport_registry_map_115 as registry

class ShiftOfUndef(unittest.TestCase):
    def check(self, mod):
        # multi-bit shl: OF undefined, jo/jl must halt instead of reading invented False
        m = mod.Machine(None); m.regs[0] = 0x4000000000000000; m.of = True
        m.step(mod.Insn(0, 3, "shl", ("r", 0), ("i", 3), width=8))
        self.assertIsNone(m.of)
        with self.assertRaises(mod.Halt):
            m.condition(0)
        with self.assertRaises(mod.Halt):
            m.condition(12)
        # multi-bit rol: stale OF must not survive
        m = mod.Machine(None); m.regs[0] = 0x8000000000000001; m.of = True
        m.step(mod.Insn(0, 3, "rol", ("r", 0), ("i", 3), width=8))
        self.assertIsNone(m.of)
        # multi-bit shld
        m = mod.Machine(None); m.regs[0] = 0x8000000000000000; m.regs[3] = 0xF; m.of = False
        m.step(mod.Insn(0, 4, "shld", ("r", 0), ("r", 3), width=8, target=2))
        self.assertIsNone(m.of)
        # count 1: OF defined (shr of negative -> OF True)
        m = mod.Machine(None); m.regs[0] = 0x8000000000000000
        m.step(mod.Insn(0, 3, "shr", ("r", 0), ("i", 1), width=8))
        self.assertIs(m.of, True)
        self.assertTrue(m.condition(0))
        # count 0: flags preserved
        m = mod.Machine(None); m.regs[0] = 5; m.of = True
        m.step(mod.Insn(0, 3, "shl", ("r", 0), ("i", 0), width=8))
        self.assertIs(m.of, True)
    def test_consensus_signer_front(self): self.check(signer)
    def test_transport_registry_map(self): self.check(registry)

if __name__ == "__main__":
    unittest.main()
