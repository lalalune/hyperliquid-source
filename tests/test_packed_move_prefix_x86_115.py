import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def decode(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class PackedMovePrefixTests(unittest.TestCase):
    def test_valid_forms_still_decode(self):
        # MOVAPS/MOVAPD, MOVDQA/MOVDQU load+store, MOVLPS/MOVLPD store.
        for raw in ([0x0F, 0x28, 0xC1], [0x66, 0x0F, 0x28, 0xC1],
                    [0x0F, 0x29, 0xC1], [0x66, 0x0F, 0x29, 0xC1],
                    [0x66, 0x0F, 0x6F, 0xC1], [0xF3, 0x0F, 0x6F, 0xC1],
                    [0x66, 0xF3, 0x0F, 0x6F, 0xC1],
                    [0x66, 0x0F, 0x7F, 0xC1], [0xF3, 0x0F, 0x7F, 0xC1],
                    [0x0F, 0x13, 0x08], [0x66, 0x0F, 0x13, 0x08]):
            row = decode(raw)
            self.assertIn(row.op, ("movx", "movq"), raw)

    def test_f2_f3_movaps_movapd_refused(self):
        for raw in ([0xF2, 0x0F, 0x28, 0xC1], [0xF3, 0x0F, 0x28, 0xC1],
                    [0x66, 0xF3, 0x0F, 0x28, 0xC1], [0xF3, 0x66, 0x0F, 0x28, 0xC1],
                    [0xF2, 0x0F, 0x29, 0xC1], [0xF3, 0x0F, 0x29, 0xC1]):
            with self.assertRaises(x86_115.EvidenceError, msg=str(raw)):
                decode(raw)

    def test_plain_mmx_and_f2_movdqa_movdqu_refused(self):
        # Unprefixed 0F6F/0F7F are MMX MOVQ (64-bit, MM registers), and
        # F2 has no packed-move form; neither is a 128-bit XMM move.
        for raw in ([0x0F, 0x6F, 0xC1], [0x0F, 0x7F, 0xC1],
                    [0xF2, 0x0F, 0x6F, 0xC1], [0xF2, 0x0F, 0x7F, 0xC1],
                    [0x66, 0xF2, 0x0F, 0x6F, 0xC1], [0xF2, 0x66, 0x0F, 0x7F, 0xC1]):
            with self.assertRaises(x86_115.EvidenceError, msg=str(raw)):
                decode(raw)

    def test_f2_f3_movlps_store_refused(self):
        for raw in ([0xF2, 0x0F, 0x13, 0x08], [0xF3, 0x0F, 0x13, 0x08]):
            with self.assertRaises(x86_115.EvidenceError, msg=str(raw)):
                decode(raw)


if __name__ == "__main__":
    unittest.main()
