import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_signer_front_115  # noqa: E402
import const_name_flow_115  # noqa: E402

TOOLS = (consensus_signer_front_115, const_name_flow_115)
VA = 0x1000


def decode(tool, code):
    return tool.decode(lambda va, n: code.ljust(16, b"\x90"), VA)


def run(tool, code, rax=0, rdx=0, rcx=0):
    machine = tool.Machine.__new__(tool.Machine)
    machine.regs = [0] * 16
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RDX] = rdx
    machine.regs[tool.RCX] = rcx
    machine.cf = machine.of = machine.sf = machine.zf = machine.pf = False
    nxt = machine.step(decode(tool, code))
    return nxt, machine


class IdivTests(unittest.TestCase):
    def test_decode_all_widths(self):
        # F6 /7 = idiv r/m8, 66 F7 /7 = idiv r/m16,
        # F7 /7 = idiv r/m32, 48 F7 /7 = idiv r/m64.
        forms = ((bytes.fromhex("f6f9"), 2, 1),
                 (bytes.fromhex("66f7f9"), 3, 2),
                 (bytes.fromhex("f7f9"), 2, 4),
                 (bytes.fromhex("48f7f9"), 3, 8))
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code, size, width in forms:
                    insn = decode(tool, code)
                    self.assertEqual(insn.op, "idiv")
                    self.assertEqual(insn.size, size)
                    self.assertEqual(insn.width, width)
                    self.assertEqual(insn.a, ("r", tool.RCX))

    def test_byte_form_truncates_toward_zero(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # AX = -7, CL = 2: AL = -3, AH = -1 (remainder takes
                # the dividend's sign); RDX and upper RAX untouched.
                nxt, machine = run(tool, bytes.fromhex("f6f9"),
                                   rax=0x1234FFF9, rdx=0x77, rcx=2)
                self.assertEqual(nxt, VA + 2)
                self.assertEqual(machine.regs[tool.RAX], 0x1234FFFD)
                self.assertEqual(machine.regs[tool.RDX], 0x77)

    def test_word_and_dword_forms(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # DX:AX = -1000, CX = 7: AX = -142, DX = -6, and the
                # upper halves of RAX/RDX survive a 16-bit divide.
                _, machine = run(tool, bytes.fromhex("66f7f9"),
                                 rax=0xAAAAFC18, rdx=0xBBBBFFFF, rcx=7)
                self.assertEqual(machine.regs[tool.RAX], 0xAAAAFF72)
                self.assertEqual(machine.regs[tool.RDX], 0xBBBBFFFA)
                # EDX:EAX = -100, ECX = 7: EAX = -14, EDX = -2,
                # zero-extended into RAX/RDX.
                _, machine = run(tool, bytes.fromhex("f7f9"),
                                 rax=0xFFFFFF9C, rdx=0xFFFFFFFF, rcx=7)
                self.assertEqual(machine.regs[tool.RAX], 0xFFFFFFF2)
                self.assertEqual(machine.regs[tool.RDX], 0xFFFFFFFE)

    def test_qword_form_negative_divisor(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # RDX:RAX = -100, RCX = -7: RAX = 14, RDX = -2.
                _, machine = run(tool, bytes.fromhex("48f7f9"),
                                 rax=(1 << 64) - 100, rdx=(1 << 64) - 1,
                                 rcx=(1 << 64) - 7)
                self.assertEqual(machine.regs[tool.RAX], 14)
                self.assertEqual(machine.regs[tool.RDX], (1 << 64) - 2)

    def test_zero_and_overflow_halt(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.Halt):
                    run(tool, bytes.fromhex("f7f9"), rax=1, rcx=0)
                # AX = -128, CL = -1: quotient 128 does not fit AL.
                with self.assertRaises(tool.Halt):
                    run(tool, bytes.fromhex("f6f9"), rax=0xFF80, rcx=0xFF)

    def test_high_byte_divisor_refused_without_rex(self):
        # F6 /7 with mod=3 and rm=4..7 names AH/CH/DH/BH without a
        # REX prefix; finish() refuses high-byte operands for every
        # non-mov op, so byte idiv never reads the low byte of
        # RSP/RBP/RSI/RDI as the divisor.  With a bare REX the same
        # encoding names SPL and decodes.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for rm in (0xFC, 0xFD, 0xFE, 0xFF):
                    with self.assertRaises(tool.EvidenceError):
                        decode(tool, bytes((0xF6, rm)))
                insn = decode(tool, bytes.fromhex("40f6fc"))
                self.assertEqual(insn.op, "idiv")
                self.assertEqual(insn.a, ("r", 4))


if __name__ == "__main__":
    unittest.main()
