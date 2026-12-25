import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import prune_user_states_115 as tool  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def make():
    machine = tool.Machine.__new__(tool.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine


class CmpxchgTests(unittest.TestCase):
    def test_decode_0f_b0_is_byte_cmpxchg(self):
        row = tool.decode(window([0x0F, 0xB0, 0xC3]), 0)
        self.assertEqual((row.op, row.width), ("cmpxchg", 1))
        self.assertEqual((row.a, row.b), (("r", tool.RBX), ("r", tool.RAX)))
        row = tool.decode(window([0x48, 0x0F, 0xB1, 0xC3]), 0)
        self.assertEqual((row.op, row.width), ("cmpxchg", 8))

    def test_byte_cmpxchg_match_and_mismatch(self):
        machine = make()
        machine.regs[tool.RAX] = 5
        machine.regs[tool.RBX] = 5
        machine.regs[tool.RCX] = 9
        machine.step(tool.Insn(0, 3, "cmpxchg", ("r", tool.RBX),
                               ("r", tool.RCX), width=1))
        self.assertEqual(machine.regs[tool.RBX] & 0xFF, 9)
        self.assertTrue(machine.zf)
        machine = make()
        machine.regs[tool.RAX] = 4
        machine.regs[tool.RBX] = 5
        machine.regs[tool.RCX] = 9
        machine.step(tool.Insn(0, 3, "cmpxchg", ("r", tool.RBX),
                               ("r", tool.RCX), width=1))
        self.assertEqual(machine.regs[tool.RBX] & 0xFF, 5)
        self.assertEqual(machine.regs[tool.RAX] & 0xFF, 5)
        self.assertFalse(machine.zf)

    def test_qword_cmpxchg_mismatch_loads_rax(self):
        machine = make()
        machine.regs[tool.RAX] = 7
        machine.regs[tool.RBX] = 8
        machine.regs[tool.RCX] = 9
        row = tool.decode(window([0x48, 0x0F, 0xB1, 0xCB]), 0)
        machine.step(row)
        self.assertEqual(machine.regs[tool.RBX], 8)
        self.assertEqual(machine.regs[tool.RAX], 8)
        self.assertFalse(machine.zf)

    def test_byte_cmpxchg_high_byte_registers_refused_without_rex(self):
        # 0F B0 E3 = CMPXCHG BL, AH and 0F B0 C4 = CMPXCHG AH, AL:
        # without REX, fields 4-7 are AH/CH/DH/BH, which this tool
        # refuses (finish() high-byte guard), like the other byte forms.
        for raw in ([0x0F, 0xB0, 0xE3], [0x0F, 0xB0, 0xC4]):
            with self.assertRaises(tool.EvidenceError):
                tool.decode(window(raw), 0)
        # With any REX prefix, field 4 is SPL and decodes normally.
        row = tool.decode(window([0x40, 0x0F, 0xB0, 0xE3]), 0)
        self.assertEqual((row.op, row.width), ("cmpxchg", 1))
        self.assertEqual((row.a, row.b), (("r", tool.RBX), ("r", tool.RSP)))


if __name__ == "__main__":
    unittest.main()
