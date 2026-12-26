import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def dec(code, va=0x1000):
    code = bytes(code) + b"\x90" * 16
    return x86_115.decode(lambda a, n: code[a - va:a - va + n], va)


class Opsize16ControlTests(unittest.TestCase):
    """66h without REX.W makes near CALL/JMP/Jcc take a rel16 operand
    and RET/CALL/JMP indirect/ENTER/LEAVE move a 16-bit stack slot.
    The shared decoder must refuse those forms instead of reading a
    rel32 / executing the 64-bit form (precedent: merged #21741,
    #21810, #21948 for per-tool copies)."""

    def test_opsize16_near_branches_refused(self):
        for code in ([0x66, 0xE8, 0, 0], [0x66, 0xE9, 0, 0],
                     [0x66, 0x0F, 0x84, 0, 0], [0x66, 0x0F, 0x8F, 0, 0]):
            with self.assertRaises(x86_115.EvidenceError, msg=bytes(code).hex()):
                dec(code)

    def test_opsize16_ret_enter_leave_refused(self):
        for code in ([0x66, 0xC3], [0x66, 0xC2, 8, 0],
                     [0x66, 0xC8, 16, 0, 0], [0x66, 0xC9]):
            with self.assertRaises(x86_115.EvidenceError, msg=bytes(code).hex()):
                dec(code)

    def test_opsize16_indirect_call_jmp_refused(self):
        # 66 FF D0 call ax / 66 FF E0 jmp ax
        for code in ([0x66, 0xFF, 0xD0], [0x66, 0xFF, 0xE0]):
            with self.assertRaises(x86_115.EvidenceError, msg=bytes(code).hex()):
                dec(code)

    def test_plain_and_rex_w_forms_still_decode(self):
        self.assertEqual(dec([0xE8, 0, 0, 0, 0]).op, "call")
        self.assertEqual(dec([0xE9, 0, 0, 0, 0]).op, "jmp")
        self.assertEqual(dec([0x0F, 0x84, 0, 0, 0, 0]).op, "jcc")
        self.assertEqual(dec([0xC3]).op, "ret")
        self.assertEqual(dec([0xC2, 8, 0]).op, "ret")
        self.assertEqual(dec([0xC8, 16, 0, 0]).op, "enter")
        self.assertEqual(dec([0xC9]).op, "leave")
        self.assertEqual(dec([0xFF, 0xD0]).op, "calli")
        self.assertEqual(dec([0xFF, 0xE0]).op, "jmpi")
        # REX.W overrides 66h: operand size is 64-bit again.
        self.assertEqual(dec([0x66, 0x48, 0xE8, 0, 0, 0, 0]).op, "call")
        self.assertEqual(dec([0x66, 0x48, 0xC3]).op, "ret")
        self.assertEqual(dec([0x66, 0x48, 0xFF, 0xD0]).op, "calli")

    def test_short_branches_unaffected_by_66(self):
        self.assertEqual(dec([0x66, 0xEB, 0]).op, "jmp")
        self.assertEqual(dec([0x66, 0x74, 0]).op, "jcc")


if __name__ == "__main__":
    unittest.main()
