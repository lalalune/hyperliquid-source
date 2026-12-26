import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115  # noqa: E402
import consensus_signer_front_115  # noqa: E402

TOOLS = (book_insert_ring_115, consensus_signer_front_115)


def decode(tool, code):
    return tool.decode(lambda va, n: code.ljust(16, b"\x90"), 0x1000)


class SetccPrefixTests(unittest.TestCase):
    def test_f2_f3_setcc_forms_refused(self):
        # SETcc is 0F90-0F9F /0 with no F2/F3 mandatory-prefix form;
        # the F2/F3 encodings are #UD (Intel SDM), not byte stores.
        refused = (
            b"\xf2\x0f\x94\xc0",  # F2 sete al
            b"\xf3\x0f\x94\xc0",  # F3 sete al
            b"\xf2\x0f\x95\x08",  # F2 setne [rax]
            b"\xf3\x0f\x9f\xc0",  # F3 setg al
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code in refused:
                    with self.assertRaises(tool.EvidenceError):
                        decode(tool, code)

    def test_defined_forms_still_decode(self):
        defined = (
            (b"\x0f\x94\xc0", 4),  # sete al
            (b"\x0f\x95\x08", 5),  # setne [rax]
            (b"\x0f\x9f\xc0", 15),  # setg al
            (b"\x0f\x90\xc0", 0),  # seto al
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code, cc in defined:
                    insn = decode(tool, code)
                    self.assertEqual(insn.op, "set")
                    self.assertEqual(insn.cc, cc)
                    self.assertEqual(insn.size, len(code))


if __name__ == "__main__":
    unittest.main()
