import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(name, types.ModuleType(name))
import node_runtime_cli_validators_115 as cli
import order_value_gate_115 as gate

class CliShiftTest(unittest.TestCase):
    def run_insn(self, code, value):
        emu = cli.Emu.__new__(cli.Emu)
        emu.reset()
        emu.patches = {0x1000 + i: b for i, b in enumerate(code)}
        emu.img = None
        emu.ip = 0x1000
        emu.regs[0] = value
        emu.cf = emu.of = 9
        emu.step()
        return emu
    def test_shl1_of(self):
        e = self.run_insn(bytes([0xC1, 0xE0, 1]), 0x40000000)
        self.assertEqual((e.regs[0], e.cf, e.of), (0x80000000, 0, 1))
        e = self.run_insn(bytes([0xC1, 0xE0, 1]), 0xC0000000)
        self.assertEqual((e.regs[0], e.cf, e.of), (0x80000000, 1, 0))
    def test_shr1_of(self):
        e = self.run_insn(bytes([0xC1, 0xE8, 1]), 0x80000000)
        self.assertEqual((e.regs[0], e.cf, e.of), (0x40000000, 0, 1))
        e = self.run_insn(bytes([0xC1, 0xE8, 1]), 0x00000001)
        self.assertEqual((e.regs[0], e.cf, e.of), (0, 1, 0))
    def test_shl_word_past_width_cf(self):
        e = self.run_insn(bytes([0x66, 0xC1, 0xE0, 17]), 0xFFFF)
        self.assertEqual((e.regs[0] & 0xFFFF, e.cf), (0, 0))
        e = self.run_insn(bytes([0x66, 0xC1, 0xE0, 16]), 0x8001)
        self.assertEqual((e.regs[0] & 0xFFFF, e.cf), (0, 1))

class GateShiftTest(unittest.TestCase):
    def machine(self):
        m = gate.Machine.__new__(gate.Machine)
        m.flags = [True, True, True, True, False]
        m.pc = 0
        return m
    def test_count_masked_and_zero_preserves_flags(self):
        m = self.machine()
        out = m.shift(gate.const(0x40000000), 4, 32, 32)  # masked to 0
        self.assertEqual(out.v, 0x40000000)
        self.assertEqual(m.flags[:4], [True, True, True, True])
        m = self.machine()
        out = m.shift(gate.const(5), 5, 64, 64)  # masked to 0
        self.assertEqual(out.v, 5)
        self.assertEqual(m.flags[:4], [True, True, True, True])
    def test_shl_shr_cf_of(self):
        m = self.machine()
        out = m.shift(gate.const(0x40000000), 4, 1, 32)
        self.assertEqual((out.v, m.flags[:4]), (0x80000000, [False, False, True, True]))
        m = self.machine()
        out = m.shift(gate.const(1 << 63), 5, 1, 64)
        self.assertEqual((out.v, m.flags[:4]), (1 << 62, [False, False, False, True]))
        m = self.machine()
        out = m.shift(gate.const(0xFFFF), 4, 17, 16)
        self.assertEqual((out.v, m.flags[0]), (0, False))

if __name__ == "__main__":
    unittest.main()
