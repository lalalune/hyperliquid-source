import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


# REX.W + opcode + ModRM C1: bit index in rax (reg), operand rcx (rm).
REG_FORMS = ((0xA3, "bt"), (0xAB, "btsr"), (0xB3, "btr"), (0xBB, "btc"))


class BitTestFamilyTests(unittest.TestCase):
    def step(self, raw, index=5, value=0b1010_0000):
        machine = x86_115.Machine(None)
        machine.regs[0] = index
        machine.regs[1] = value
        machine.step(x86_115.decode(window(raw), 0))
        return machine

    def test_register_forms_decode(self):
        for opcode, op in REG_FORMS:
            row = x86_115.decode(window([0x48, 0x0F, opcode, 0xC1]), 0)
            self.assertEqual((row.op, row.size), (op, 4))

    def test_bt_sets_cf_without_writing(self):
        machine = self.step([0x48, 0x0F, 0xA3, 0xC1])
        self.assertTrue(machine.cf)
        self.assertEqual(machine.regs[1], 0b1010_0000)
        machine = self.step([0x48, 0x0F, 0xA3, 0xC1], index=6)
        self.assertFalse(machine.cf)
        self.assertEqual(machine.regs[1], 0b1010_0000)

    def test_btr_clears_and_btc_complements(self):
        machine = self.step([0x48, 0x0F, 0xB3, 0xC1])
        self.assertTrue(machine.cf)
        self.assertEqual(machine.regs[1], 0b1000_0000)
        machine = self.step([0x48, 0x0F, 0xBB, 0xC1], index=6)
        self.assertFalse(machine.cf)
        self.assertEqual(machine.regs[1], 0b1110_0000)

    def test_bts_still_sets(self):
        machine = self.step([0x48, 0x0F, 0xAB, 0xC1], index=6)
        self.assertFalse(machine.cf)
        self.assertEqual(machine.regs[1], 0b1110_0000)

    def test_immediate_forms(self):
        # 0F BA /4 bt, /5 bts, /6 btr, /7 btc with imm8 bit index.
        for modrm, op in ((0xE1, "bt"), (0xE9, "btsr"), (0xF1, "btr"), (0xF9, "btc")):
            row = x86_115.decode(window([0x48, 0x0F, 0xBA, modrm, 0x05]), 0)
            self.assertEqual((row.op, row.size), (op, 5))
        machine = self.step([0x48, 0x0F, 0xBA, 0xF1, 0x05])
        self.assertTrue(machine.cf)
        self.assertEqual(machine.regs[1], 0b1000_0000)
        machine = self.step([0x48, 0x0F, 0xBA, 0xF9, 0x06])
        self.assertFalse(machine.cf)
        self.assertEqual(machine.regs[1], 0b1110_0000)

    def test_undefined_flags_poisoned_including_zf(self):
        # Intel: CF = selected bit; OF/SF/ZF/AF/PF are undefined after
        # BT/BTS/BTR/BTC. A following je must refuse, not read stale ZF.
        for opcode, _op in REG_FORMS:
            machine = x86_115.Machine(None)
            machine.regs[0] = 5
            machine.regs[1] = 0b1010_0000
            machine.zf = True
            machine.step(x86_115.decode(window([0x48, 0x0F, opcode, 0xC1]), 0))
            self.assertTrue(machine.cf)
            self.assertEqual(machine.unsupported_flags,
                             {"of", "sf", "zf", "af", "pf"})
            with self.assertRaises(x86_115.Halt):
                machine.condition(4)  # je


if __name__ == "__main__":
    unittest.main()
