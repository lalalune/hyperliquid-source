import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, n: data[va:va + n], 0)


class MandatoryPrefix66Tests(unittest.TestCase):
    def test_f2_f3_win_over_66_for_scalar_forms(self):
        # F2/F3 are the SSE mandatory prefix when present; a 66 in
        # either order is ignored, it does not select the packed
        # double form (objdump: data16 addsd / cmpeqsd / movq).
        for raw in ([0x66, 0xF2, 0x0F, 0x58, 0xC1], [0xF2, 0x66, 0x0F, 0x58, 0xC1]):
            self.assertEqual(dec(raw).op, "addsd", raw)
        self.assertEqual(dec([0x66, 0xF2, 0x0F, 0xC2, 0xC1, 0x00]).op, "cmpeqsd")
        self.assertEqual(dec([0x66, 0xF3, 0x0F, 0x70, 0xC1, 0x00]).op, "pshufhw")
        self.assertEqual(dec([0x66, 0xF2, 0x0F, 0x70, 0xC1, 0x00]).op, "pshuflw")
        row = dec([0x66, 0xF3, 0x0F, 0x7E, 0xC1])  # movq xmm0, xmm1
        self.assertEqual((row.op, row.a, row.b), ("movq", ("x", 0), ("x", 1)))
        # 66 is ignored for cvtsi2ss too; there is no 16-bit form.
        self.assertEqual(dec([0x66, 0xF3, 0x0F, 0x2A, 0xC1]).op, "cvtsi2ss")

    def test_f2_f3_with_66_only_forms_refused(self):
        # Packed-integer / 66-only forms have no F2/F3 encoding:
        # pxor, pinsrw, movmskpd, psrlw, ucomisd, movd, pmovmskb
        # and the 66 0F D6 movq store are all #UD with F2/F3 added
        # (F3/F2 66 0F D6 are movq2dq/movdq2q, also unmodeled).
        for raw in ([0xF3, 0x66, 0x0F, 0xEF, 0xC1], [0x66, 0xF2, 0x0F, 0xEF, 0xC1],
                    [0xF3, 0x66, 0x0F, 0xC4, 0xC1, 0x00],
                    [0xF2, 0x66, 0x0F, 0x50, 0xC1],
                    [0xF3, 0x66, 0x0F, 0x71, 0xD2, 0x01],
                    [0xF3, 0x66, 0x0F, 0x2E, 0xC1],
                    [0xF2, 0x66, 0x0F, 0x6E, 0xC1],
                    [0xF2, 0x66, 0x0F, 0xD7, 0xC1],
                    [0xF3, 0x66, 0x0F, 0xD6, 0xC1],
                    [0x66, 0xF3, 0x0F, 0x58, 0xC1]):  # addss, unmodeled
            with self.assertRaises(x86_115.EvidenceError, msg=str(raw)):
                dec(raw)

    def test_plain_forms_unchanged(self):
        self.assertEqual(dec([0x66, 0x0F, 0x58, 0xC1]).op, "addpd")
        self.assertEqual(dec([0xF2, 0x0F, 0x58, 0xC1]).op, "addsd")
        self.assertEqual(dec([0x66, 0x0F, 0xEF, 0xC1]).op, "xorps")
        self.assertEqual(dec([0x66, 0x0F, 0x70, 0xC1, 0x00]).op, "pshufd")
        self.assertEqual(dec([0x66, 0x0F, 0xD6, 0xC1]).op, "movq")
        self.assertEqual(dec([0xF3, 0x0F, 0x2A, 0xC1]).op, "cvtsi2ss")


if __name__ == "__main__":
    unittest.main()
