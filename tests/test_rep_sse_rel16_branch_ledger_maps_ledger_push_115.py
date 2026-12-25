import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ledger_maps_115  # noqa: E402
import ledger_push_115  # noqa: E402

MODULES = (ledger_maps_115, ledger_push_115)


def decode(module, code):
    return module.decode_one(bytes(code) + b"\x90" * 16, 0, 0x1000)


class RepSseRel16BranchTests(unittest.TestCase):
    def test_rep_prefix_on_movaps_xorps_unpcklps_rejected(self):
        # A lone F2/F3 before 0F 28/29 (movaps/movapd), 0F 57
        # (xorps/xorpd) or 0F 14 (unpcklps) is #UD; it must not be
        # modelled as movsd/movaps, xorps or unpcklps.
        for module in MODULES:
            for code in ([0xF2, 0x0F, 0x28, 0xC0], [0xF3, 0x0F, 0x28, 0xC0],
                         [0xF2, 0x0F, 0x29, 0xC0], [0xF3, 0x0F, 0x29, 0x00],
                         [0xF2, 0x0F, 0x57, 0xC0], [0xF3, 0x0F, 0x57, 0xC0],
                         [0xF2, 0x0F, 0x14, 0xC0], [0xF3, 0x0F, 0x14, 0xC0]):
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_opsize16_near_branches_rejected(self):
        # 66 E8/E9 and 66 0F 8x take a rel16 (not rel32) displacement,
        # and 66 FF /2 is not the 64-bit indirect call; refuse them
        # instead of misstating length, target and operand width.
        for module in MODULES:
            for code in ([0x66, 0xE8, 0, 0, 0, 0], [0x66, 0xE9, 0, 0, 0, 0],
                         [0x66, 0x0F, 0x84, 0, 0, 0, 0],
                         [0x66, 0xFF, 0xD0], [0x66, 0xFF, 0x10]):
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_valid_forms_still_decode(self):
        for module in MODULES:
            for code, op, width in (
                    ([0x0F, 0x28, 0xC0], "movaps", 128),
                    ([0x66, 0x0F, 0x28, 0xC0], "movapd", 128),
                    ([0x0F, 0x29, 0xC0], "movaps", 128),
                    ([0xF2, 0x0F, 0x10, 0xC0], "movsd", 64),
                    ([0x0F, 0x57, 0xC0], "xorps", 128),
                    ([0x66, 0x0F, 0x57, 0xC0], "xorpd", 128),
                    ([0x0F, 0x14, 0xC0], "unpcklps", 128)):
                row = decode(module, code)
                self.assertEqual((row.op, row.width), (op, width))
            # REX.W overrides 66h: rel32 branches and 64-bit call decode.
            row = decode(module, [0xE8, 5, 0, 0, 0])
            self.assertEqual((row.op, row.size, row.ops), ("call", 5, (("t", 0x100A),)))
            row = decode(module, [0x66, 0x48, 0xE8, 5, 0, 0, 0])
            self.assertEqual((row.op, row.size, row.ops), ("call", 7, (("t", 0x100C),)))
            row = decode(module, [0x0F, 0x84, 5, 0, 0, 0])
            self.assertEqual((row.op, row.size, row.ops), ("je", 6, (("t", 0x100B),)))
            row = decode(module, [0x66, 0x48, 0x0F, 0x84, 5, 0, 0, 0])
            self.assertEqual((row.op, row.size, row.ops), ("je", 8, (("t", 0x100D),)))
            row = decode(module, [0xFF, 0xD0])
            self.assertEqual((row.op, row.ops, row.width), ("call", (("r", 0, 32),), 64))
            row = decode(module, [0x66, 0x48, 0xFF, 0xD0])
            self.assertEqual((row.op, row.ops, row.width), ("call", (("r", 0, 64),), 64))


if __name__ == "__main__":
    unittest.main()
