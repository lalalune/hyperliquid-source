import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115  # noqa: E402
import book_peer_links_115  # noqa: E402

TOOLS = (book_insert_ring_115, book_peer_links_115)


def decode(tool, code):
    return tool.decode(lambda va, n: code.ljust(16, b"\x90"), 0x1000)


class RepPrefixVectorTests(unittest.TestCase):
    def test_rep_prefixed_no_prefix_forms_refused(self):
        # XORPS (0F 57) and UNPCKLPS (0F 14) are no-prefix SSE
        # encodings (66 forms are XORPD / PUNPCKLDQ via 0F 62);
        # F2/F3 here is #UD, not a scalar variant (Intel SDM).
        refused = (
            b"\xf3\x0f\x57\xc1",  # rep xorps xmm0, xmm1
            b"\xf2\x0f\x57\xc1",  # repne xorps xmm0, xmm1
            b"\xf3\x0f\x57\x08",  # rep xorps xmm1, [rax]
            b"\xf2\x0f\x57\x08",  # repne xorps xmm1, [rax]
            b"\xf3\x0f\x14\xc1",  # rep unpcklps xmm0, xmm1
            b"\xf2\x0f\x14\xc1",  # repne unpcklps xmm0, xmm1
            b"\xf3\x0f\x14\x08",  # rep unpcklps xmm1, [rax]
            b"\xf2\x0f\x14\x08",  # repne unpcklps xmm1, [rax]
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code in refused:
                    with self.assertRaises(tool.EvidenceError):
                        decode(tool, code)

    def test_defined_forms_decode(self):
        allowed = (
            (b"\x0f\x57\xc1", "xorps"),        # xorps xmm0, xmm1
            (b"\x66\x0f\x57\xc1", "xorps"),    # xorpd xmm0, xmm1
            (b"\x66\x0f\xef\xc1", "xorps"),    # pxor xmm0, xmm1
            (b"\x0f\x14\xc1", "punpckldq"),    # unpcklps xmm0, xmm1
            (b"\x66\x0f\x62\xc1", "punpckldq"),  # punpckldq xmm0, xmm1
            (b"\x66\x0f\x54\xc1", "andpd"),    # andpd xmm0, xmm1
            (b"\x66\x0f\xfd\xc1", "paddw"),    # paddw xmm0, xmm1
            (b"\xf2\x0f\x58\xc1", "addsd"),    # addsd xmm0, xmm1
            (b"\xf3\x0f\x58\xc1", "addss"),    # addss xmm0, xmm1
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code, op in allowed:
                    self.assertEqual(decode(tool, code).op, op)


if __name__ == "__main__":
    unittest.main()
