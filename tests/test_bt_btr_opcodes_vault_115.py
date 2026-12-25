import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vault_amount_helper115  # noqa: E402
import vault_base_conversion115  # noqa: E402
import vault_withdraw_gate_115  # noqa: E402
import vaults_transfer_wrappers_115  # noqa: E402

TOOLS = (
    vault_amount_helper115,
    vault_base_conversion115,
    vault_withdraw_gate_115,
    vaults_transfer_wrappers_115,
)


class _Image:
    # Register-only steps never read the image.
    def relative(self):
        return {}


def run(tool, code, rax, rbx):
    window = bytes(code) + bytes(16)
    insn = tool.decode(lambda va, n: window[:n], 0)
    machine = tool.Machine(_Image())
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.step(insn)
    return machine


class BtBtrOpcodeTests(unittest.TestCase):
    def test_bt_reg_sets_cf_without_clearing_bit(self):
        # 48 0f a3 d8 = bt rax, rbx: copies the bit to CF, destination
        # is not modified (that is BTR, 0f b3).
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, [0x48, 0x0F, 0xA3, 0xD8], 0xFF, 3)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xFF)
                machine = run(tool, [0x48, 0x0F, 0xA3, 0xD8], 0xF7, 3)
                self.assertFalse(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)

    def test_btr_reg_clears_bit(self):
        # 48 0f b3 d8 = btr rax, rbx.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, [0x48, 0x0F, 0xB3, 0xD8], 0xFF, 3)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)
                machine = run(tool, [0x48, 0x0F, 0xB3, 0xD8], 0xF7, 3)
                self.assertFalse(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)

    def test_bt_imm_still_works(self):
        # 48 0f ba e0 03 = bt rax, 3.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, [0x48, 0x0F, 0xBA, 0xE0, 0x03], 0xFF, 0)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xFF)


if __name__ == "__main__":
    unittest.main()
