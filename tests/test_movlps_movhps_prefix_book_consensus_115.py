import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_clear_115  # noqa: E402
import consensus_block_batch_115  # noqa: E402

TOOLS = (book_peer_clear_115, consensus_block_batch_115)


def decode(tool, code):
    return tool.decode(lambda va, n: code.ljust(16, b"\x90"), 0x1000)


class MovlpsMovhpsPrefixTests(unittest.TestCase):
    def test_f2_f3_movlps_store_forms_refused(self):
        # MOVLPS store is 0F13 and MOVLPD store is 66 0F13; the
        # F2/F3 encodings are #UD (Intel SDM), not 8-byte stores.
        refused = (
            b"\xf2\x0f\x13\x08",  # F2 movlps [rax], xmm1
            b"\xf3\x0f\x13\x08",  # F3 movlps [rax], xmm1
            b"\xf2\x0f\x13\x00",  # F2 movlps [rax], xmm0
            b"\xf3\x0f\x13\x10",  # F3 movlps [rax], xmm2
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code in refused:
                    with self.assertRaises(tool.EvidenceError):
                        decode(tool, code)

    def test_f2_f3_movhps_movlhps_forms_refused(self):
        # MOVHPS load is 0F16 (memory) and MOVLHPS is 0F16 with
        # mod=11; neither takes an F2/F3 prefix (#UD).
        refused = (
            b"\xf2\x0f\x16\x08",  # F2 movhps xmm1, [rax]
            b"\xf3\x0f\x16\x08",  # F3 movhps xmm1, [rax]
            b"\xf2\x0f\x16\xc1",  # F2 movlhps xmm0, xmm1
            b"\xf3\x0f\x16\xc1",  # F3 movlhps xmm0, xmm1
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code in refused:
                    with self.assertRaises(tool.EvidenceError):
                        decode(tool, code)

    def test_defined_forms_still_decode(self):
        defined = (
            (b"\x0f\x13\x08", "movq"),      # movlps [rax], xmm1
            (b"\x66\x0f\x13\x08", "movq"),  # movlpd [rax], xmm1
            (b"\x0f\x16\x08", "movhps"),    # movhps xmm1, [rax]
            (b"\x0f\x16\xc1", "movlhps"),   # movlhps xmm0, xmm1
            (b"\x0f\x12\x08", "movlps"),    # movlps xmm1, [rax]
            (b"\x0f\x17\x08", "movhpsout"),  # movhps [rax], xmm1
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code, op in defined:
                    insn = decode(tool, code)
                    self.assertEqual(insn.op, op)
                    self.assertEqual(insn.width, 8)
                    self.assertEqual(insn.size, len(code))


if __name__ == "__main__":
    unittest.main()
