import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115  # noqa: E402
import action_wire_signing_digest_115  # noqa: E402
import book_peer_clear_115  # noqa: E402
import book_slab_link_115  # noqa: E402

TOOLS = (action_wire_nonce_admission_115, action_wire_signing_digest_115, book_peer_clear_115, book_slab_link_115,)


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class CmpxchgShldTests(unittest.TestCase):
    def test_decode_0f_b0_is_byte_cmpxchg(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x0F, 0xB0, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("cmpxchg", 1))
                self.assertEqual((row.a, row.b),
                                 (("r", tool.RBX), ("r", tool.RAX)))
                row = tool.decode(window([0x48, 0x0F, 0xB1, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("cmpxchg", 8))

    def test_decode_0f_a5_is_shld_by_cl(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x48, 0x0F, 0xA5, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("shld", 8))
                self.assertEqual((row.a, row.b),
                                 (("r", tool.RBX), ("r", tool.RAX)))
                self.assertIsNone(row.target)

    def test_byte_cmpxchg_match_and_mismatch(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RAX] = 5
                machine.regs[tool.RBX] = 5
                machine.regs[tool.RCX] = 9
                machine.step(tool.Insn(0, 3, "cmpxchg", ("r", tool.RBX),
                                       ("r", tool.RCX), width=1))
                self.assertEqual(machine.regs[tool.RBX] & 0xFF, 9)
                self.assertTrue(machine.zf)
                machine = tool.Machine(None)
                machine.regs[tool.RAX] = 4
                machine.regs[tool.RBX] = 5
                machine.regs[tool.RCX] = 9
                machine.step(tool.Insn(0, 3, "cmpxchg", ("r", tool.RBX),
                                       ("r", tool.RCX), width=1))
                self.assertEqual(machine.regs[tool.RBX] & 0xFF, 5)
                self.assertEqual(machine.regs[tool.RAX] & 0xFF, 5)
                self.assertFalse(machine.zf)

    def test_shld_by_cl_shifts_in_source_bits(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RBX] = 1
                machine.regs[tool.RAX] = 0xF << 60
                machine.regs[tool.RCX] = 4
                machine.step(tool.Insn(0, 4, "shld", ("r", tool.RBX),
                                       ("r", tool.RAX), width=8))
                self.assertEqual(machine.regs[tool.RBX], 0x1F)


if __name__ == "__main__":
    unittest.main()
