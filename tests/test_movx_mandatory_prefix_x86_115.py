import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def decode(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class MovxMandatoryPrefixTests(unittest.TestCase):
    def test_mmx_and_ud_forms_rejected(self):
        # Plain 0F 6F/7F is 64-bit MMX MOVQ, not a 128-bit XMM move;
        # F2 0F 28/29/6F/7F and prefixed 0F 13 are #UD.
        for raw in ([0x0F, 0x6F, 0x00], [0x0F, 0x7F, 0x00],
                    [0xF2, 0x0F, 0x6F, 0x00], [0xF2, 0x0F, 0x7F, 0x00],
                    [0xF2, 0x0F, 0x28, 0x00], [0xF3, 0x0F, 0x29, 0x00],
                    [0x66, 0x0F, 0x13, 0x00], [0xF3, 0x0F, 0x13, 0x00]):
            with self.assertRaises(x86_115.EvidenceError, msg=bytes(raw).hex()):
                decode(raw)

    def test_xmm_forms_still_decode(self):
        for raw in ([0x0F, 0x10, 0x00], [0x66, 0x0F, 0x11, 0x00],
                    [0x0F, 0x28, 0x00], [0x66, 0x0F, 0x29, 0x00],
                    [0x66, 0x0F, 0x6F, 0x00], [0xF3, 0x0F, 0x7F, 0x00]):
            row = decode(raw)
            self.assertEqual((row.op, row.width), ("movx", 16), bytes(raw).hex())
        row = decode([0x0F, 0x13, 0x00])  # plain MOVLPS store
        self.assertEqual((row.op, row.width), ("movq", 8))


if __name__ == "__main__":
    unittest.main()
