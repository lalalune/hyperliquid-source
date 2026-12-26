import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_timed_router_115  # noqa: E402
import action_wire_nonce_admission_115  # noqa: E402

TOOLS = (action_timed_router_115, action_wire_nonce_admission_115)


def decode(tool, code):
    return tool.decode(lambda va, n: code.ljust(16, b"\x90"), 0x1000)


class MovapsMovdqaPrefixTests(unittest.TestCase):
    def test_f2_f3_movaps_forms_refused(self):
        # MOVAPS is 0F28/29 and MOVAPD is 66 0F28/29; the F2/F3
        # encodings are #UD (Intel SDM), not 16-byte xmm moves.
        refused = (
            b"\xf2\x0f\x28\xc1",  # F2 movaps xmm0, xmm1
            b"\xf3\x0f\x28\xc1",  # F3 movaps xmm0, xmm1
            b"\xf2\x0f\x29\xc1",  # F2 movaps xmm1, xmm0
            b"\xf3\x0f\x29\x08",  # F3 movaps [rax], xmm1
            b"\xf2\x0f\x28\x08",  # F2 movaps xmm1, [rax]
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code in refused:
                    with self.assertRaises(tool.EvidenceError):
                        decode(tool, code)

    def test_bare_and_f2_movdqa_forms_refused(self):
        # Only 66 0F6F/7F (MOVDQA) and F3 0F6F/7F (MOVDQU) move
        # 16 bytes. Bare 0F6F/7F is the 8-byte MMX MOVQ and the
        # F2 forms are #UD.
        refused = (
            b"\x0f\x6f\xc1",      # movq mm0, mm1 (MMX, 8 bytes)
            b"\x0f\x7f\xc1",      # movq mm1, mm0 (MMX, 8 bytes)
            b"\x0f\x6f\x08",      # movq mm1, [rax]
            b"\xf2\x0f\x6f\xc1",  # F2 movdqa xmm0, xmm1
            b"\xf2\x0f\x7f\x08",  # F2 movdqa [rax], xmm1
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code in refused:
                    with self.assertRaises(tool.EvidenceError):
                        decode(tool, code)

    def test_defined_forms_still_decode(self):
        defined = (
            b"\x0f\x28\xc1",          # movaps xmm0, xmm1
            b"\x66\x0f\x28\xc1",      # movapd xmm0, xmm1
            b"\x0f\x29\x08",          # movaps [rax], xmm1
            b"\x66\x0f\x29\x08",      # movapd [rax], xmm1
            b"\x66\x0f\x6f\xc1",      # movdqa xmm0, xmm1
            b"\xf3\x0f\x6f\xc1",      # movdqu xmm0, xmm1
            b"\x66\x0f\x7f\x08",      # movdqa [rax], xmm1
            b"\xf3\x0f\x7f\x08",      # movdqu [rax], xmm1
            b"\x0f\x10\xc1",          # movups xmm0, xmm1
            b"\x66\x0f\x10\xc1",      # movupd xmm0, xmm1
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code in defined:
                    insn = decode(tool, code)
                    self.assertEqual(insn.op, "movx")
                    self.assertEqual(insn.width, 16)
                    self.assertEqual(insn.size, len(code))


if __name__ == "__main__":
    unittest.main()
