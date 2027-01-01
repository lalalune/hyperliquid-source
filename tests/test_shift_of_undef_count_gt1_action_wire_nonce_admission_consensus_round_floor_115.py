import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115 as tool_a
import consensus_round_floor_115 as tool_b


class _Image:
    def relative(self):
        return {}


def run_op(tool, op, count):
    machine = tool.Machine(_Image())
    machine.regs[tool.RAX] = 0x4000000000000001
    machine.of = True
    machine.step(tool.Insn(0x1000, 3, op, ("r", tool.RAX), ("i", count), width=8))
    return machine


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def check_tool(self, tool, ops):
        for op in ops:
            machine = run_op(tool, op, 2)
            self.assertIsNone(machine.of, op)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(tool.Halt, msg=(op, code)):
                    machine.condition(code)
            for count in (1, 65):
                self.assertIsInstance(run_op(tool, op, count).of, bool, (op, count))
            for count in (0, 64):
                self.assertIs(run_op(tool, op, count).of, True, (op, count))

    def test_action_wire_nonce_admission(self):
        self.check_tool(tool_a, ('rol', 'ror', 'shl', 'shr', 'sar'))

    def test_consensus_round_floor(self):
        self.check_tool(tool_b, ('rol', 'ror', 'shl', 'shr', 'sar'))


if __name__ == "__main__":
    unittest.main()
