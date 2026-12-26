import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115  # noqa: E402
import bole_rate115  # noqa: E402

TOOLS = (bole_index_writer_115, bole_rate115)
VA = 0x1000


def decode(tool, code):
    return tool.decode(lambda va, n: code.ljust(16, b"\x90"), VA)


def run(tool, code, rax):
    machine = tool.Machine.__new__(tool.Machine)
    machine.regs = [0] * 16
    machine.regs[tool.RAX] = rax
    machine.cf = machine.of = True
    machine.sf = machine.zf = machine.pf = False
    nxt = machine.step(decode(tool, code))
    return nxt, machine


class TestAccumulatorImmTests(unittest.TestCase):
    def test_decode_all_widths(self):
        # A9 id = test eax, imm32; 66 A9 iw = test ax, imm16;
        # 48 A9 id = test rax, sign-extended imm32.
        forms = ((bytes.fromhex("a900100000"), 5, 4, 0x1000),
                 (bytes.fromhex("66a90010"), 4, 2, 0x1000),
                 (bytes.fromhex("48a9ffffffff"), 6, 8, -1))
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code, size, width, imm in forms:
                    insn = decode(tool, code)
                    self.assertEqual(insn.op, "test")
                    self.assertEqual(insn.size, size)
                    self.assertEqual(insn.width, width)
                    self.assertEqual(insn.a, ("r", tool.RAX))
                    self.assertEqual(insn.b, ("i", imm))

    def test_execute_sets_flags_and_writes_nothing(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 0x1000 & 0x1000 != 0: ZF=0, CF/OF cleared, RAX kept.
                nxt, machine = run(tool, bytes.fromhex("a900100000"), 0x1FFF)
                self.assertEqual(nxt, VA + 5)
                self.assertFalse(machine.zf)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)
                self.assertEqual(machine.regs[tool.RAX], 0x1FFF)
                # Disjoint bits: ZF=1.
                _, machine = run(tool, bytes.fromhex("a900100000"), 0x0FFF)
                self.assertTrue(machine.zf)
                self.assertEqual(machine.regs[tool.RAX], 0x0FFF)

    def test_66h_tests_only_ax(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # Bit 16 set but AX disjoint from imm16: ZF=1.
                _, machine = run(tool, bytes.fromhex("66a90010"), 0x10000)
                self.assertTrue(machine.zf)
                _, machine = run(tool, bytes.fromhex("66a90010"), 0x11000)
                self.assertFalse(machine.zf)

    def test_rexw_sign_extends_imm32(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # imm32 -1 sign-extends, so a lone high bit still hits.
                _, machine = run(tool, bytes.fromhex("48a9ffffffff"),
                                 1 << 63)
                self.assertFalse(machine.zf)
                self.assertTrue(machine.sf)
                _, machine = run(tool, bytes.fromhex("48a9ffffffff"), 0)
                self.assertTrue(machine.zf)
                # Bare A9 sees only EAX: high bits alone give ZF=1.
                _, machine = run(tool, bytes.fromhex("a9ffffffff"),
                                 1 << 63)
                self.assertTrue(machine.zf)


if __name__ == "__main__":
    unittest.main()
