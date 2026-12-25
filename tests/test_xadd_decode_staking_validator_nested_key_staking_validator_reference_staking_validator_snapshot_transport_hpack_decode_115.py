import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402

TOOLS = (staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115,)


def run(tool, a, b, width, rax, rbx):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.step(tool.Insn(0, 5, "xadd", a, b, width=width))
    return machine


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class XaddTests(unittest.TestCase):
    def test_decode_0f_c1_is_xadd(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x48, 0x0F, 0xC1, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("xadd", 8))
                self.assertEqual((row.a, row.b),
                                 (("r", tool.RBX), ("r", tool.RAX)))
                row = tool.decode(window([0x0F, 0xC0, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("xadd", 1))

    def test_xadd_exchanges_and_adds(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, ("r", tool.RBX), ("r", tool.RAX), 8, 5, 7)
                self.assertEqual(machine.regs[tool.RBX], 12)
                self.assertEqual(machine.regs[tool.RAX], 7)

    def test_xadd_aliased_register_keeps_sum(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, ("r", tool.RAX), ("r", tool.RAX), 8, 5, 0)
                self.assertEqual(machine.regs[tool.RAX], 10)

    def test_xadd_byte_width_sets_carry(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, ("r", tool.RBX), ("r", tool.RAX), 1, 1, 0xFF)
                self.assertEqual(machine.regs[tool.RBX] & 0xFF, 0)
                self.assertEqual(machine.regs[tool.RAX] & 0xFF, 0xFF)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.zf)


if __name__ == "__main__":
    unittest.main()
