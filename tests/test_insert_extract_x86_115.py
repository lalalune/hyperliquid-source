import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, n: data[va:va + n], 0)


def machine():
    m = x86_115.Machine(None)
    m.xmm[0] = 0x0F0E0D0C0B0A09080706050403020100
    m.xmm[1] = 0xFFEE_DDCC_BBAA_9988_7766_5544_3322_1100
    return m


class InsertExtractTests(unittest.TestCase):
    def test_pinsrb_pinsrd_pinsrq(self):
        m = machine()
        m.regs[1] = 0x12345678
        m.step(dec([0x66, 0x0F, 0x3A, 0x20, 0xC1, 0x05]))  # pinsrb xmm0, ecx, 5
        self.assertEqual(m.xmm[0] >> 40 & 0xFF, 0x78)
        m.step(dec([0x66, 0x0F, 0x3A, 0x22, 0xC1, 0x02]))  # pinsrd xmm0, ecx, 2
        self.assertEqual(m.xmm[0] >> 64 & 0xFFFFFFFF, 0x12345678)
        m.regs[1] = 0x1122334455667788
        m.step(dec([0x66, 0x48, 0x0F, 0x3A, 0x22, 0xC1, 0x01]))  # pinsrq xmm0, rcx, 1
        self.assertEqual(m.xmm[0] >> 64, 0x1122334455667788)

    def test_insertps_lane_and_zero_mask(self):
        m = machine()
        # insertps xmm0, xmm1, 0x42: src lane 1 -> dest lane 0, zero lanes 1
        m.step(dec([0x66, 0x0F, 0x3A, 0x21, 0xC1, 0x42]))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x77665544)
        self.assertEqual(m.xmm[0] >> 32 & 0xFFFFFFFF, 0)
        self.assertEqual(m.xmm[0] >> 64 & 0xFFFFFFFF, 0x0B0A0908)

    def test_pextrb_extractps_pextrd_pextrq(self):
        m = machine()
        m.regs[0] = 0xFFFFFFFFFFFFFFFF
        m.step(dec([0x66, 0x0F, 0x3A, 0x14, 0xC8, 0x05]))  # pextrb eax, xmm1, 5
        self.assertEqual(m.regs[0], 0x55)
        m.step(dec([0x66, 0x0F, 0x3A, 0x17, 0xC8, 0x02]))  # extractps eax, xmm1, 2
        self.assertEqual(m.regs[0], 0xBBAA9988)
        m.step(dec([0x66, 0x0F, 0x3A, 0x16, 0xC8, 0x01]))  # pextrd eax, xmm1, 1
        self.assertEqual(m.regs[0], 0x77665544)
        m.step(dec([0x66, 0x48, 0x0F, 0x3A, 0x16, 0xC8, 0x01]))  # pextrq rax, xmm1, 1
        self.assertEqual(m.regs[0], 0xFFEEDDCCBBAA9988)

    def test_prefix_and_unknown_refused(self):
        for raw in ([0x0F, 0x3A, 0x20, 0xC1, 0x00],          # no 66
                    [0xF3, 0x66, 0x0F, 0x3A, 0x20, 0xC1, 0x00],
                    [0x66, 0x0F, 0x3A, 0x99, 0xC1, 0x00]):     # unknown 0F3A
            with self.assertRaises(x86_115.EvidenceError, msg=str(raw)):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
