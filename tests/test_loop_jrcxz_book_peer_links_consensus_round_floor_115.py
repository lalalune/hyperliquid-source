import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_links_115  # noqa: E402
import consensus_round_floor_115  # noqa: E402

TOOLS = (book_peer_links_115, consensus_round_floor_115)
VA = 0x1000


def decode(tool, code):
    return tool.decode(lambda va, n: code.ljust(16, b"\x90"), VA)


def run(tool, code, rcx, zf=False):
    machine = tool.Machine.__new__(tool.Machine)
    machine.regs = [0] * 16
    machine.regs[tool.RCX] = rcx
    machine.cf = machine.sf = machine.of = machine.pf = False
    machine.zf = zf
    row = decode(tool, code)
    return machine.step(row), machine


class LoopJrcxzTests(unittest.TestCase):
    def test_decode_all_four_forms(self):
        # E0 LOOPNE, E1 LOOPE, E2 LOOP, E3 JRCXZ, each rel8
        # (objdump: e2 fe = loop ., e3 f8 = jrcxz -6).
        forms = ((b"\xe0\xfc", "loopne"), (b"\xe1\xfa", "loope"),
                 (b"\xe2\xfe", "loop"), (b"\xe3\x08", "jrcxz"))
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code, op in forms:
                    insn = decode(tool, code)
                    self.assertEqual(insn.op, op)
                    self.assertEqual(insn.size, 2)
                    self.assertEqual(insn.width, 8)
                    self.assertEqual(insn.target, VA + 2 + int.from_bytes(
                        code[1:2], "little", signed=True))

    def test_loop_decrements_rcx_and_branches_until_zero(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                nxt, machine = run(tool, b"\xe2\xfe", 3)
                self.assertEqual(nxt, VA)
                self.assertEqual(machine.regs[tool.RCX], 2)
                nxt, machine = run(tool, b"\xe2\xfe", 1)
                self.assertEqual(nxt, VA + 2)
                self.assertEqual(machine.regs[tool.RCX], 0)
                # RCX=0 wraps to 2**64-1, which is nonzero: taken.
                nxt, machine = run(tool, b"\xe2\xfe", 0)
                self.assertEqual(nxt, VA)
                self.assertEqual(machine.regs[tool.RCX], (1 << 64) - 1)

    def test_loope_loopne_also_test_zf_and_keep_flags(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # LOOPE (E1) needs ZF=1 after the decrement.
                nxt, machine = run(tool, b"\xe1\xfe", 2, zf=True)
                self.assertEqual((nxt, machine.regs[tool.RCX]), (VA, 1))
                nxt, machine = run(tool, b"\xe1\xfe", 2, zf=False)
                self.assertEqual((nxt, machine.regs[tool.RCX]), (VA + 2, 1))
                # LOOPNE (E0) needs ZF=0; ZF itself is not modified.
                nxt, machine = run(tool, b"\xe0\xfe", 2, zf=False)
                self.assertEqual((nxt, machine.zf), (VA, False))
                nxt, machine = run(tool, b"\xe0\xfe", 2, zf=True)
                self.assertEqual((nxt, machine.zf), (VA + 2, True))

    def test_jrcxz_tests_rcx_without_decrementing(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                nxt, machine = run(tool, b"\xe3\x08", 0)
                self.assertEqual((nxt, machine.regs[tool.RCX]), (VA + 10, 0))
                nxt, machine = run(tool, b"\xe3\x08", 5)
                self.assertEqual((nxt, machine.regs[tool.RCX]), (VA + 2, 5))


if __name__ == "__main__":
    unittest.main()
