import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def dwords(*values):
    return sum((value & 0xFFFFFFFF) << (32 * index) for index, value in enumerate(values))


class PackusdwTests(unittest.TestCase):
    def step(self, raw, dest, source):
        machine = x86_115.Machine(None)
        machine.xmm[0], machine.xmm[1] = dest, source
        machine.step(x86_115.decode(window(raw), 0))
        return machine.xmm[0]

    def test_packusdw_saturates_signed_dwords_to_unsigned_words(self):
        # 66 0F 38 2B C1 packusdw xmm0, xmm1: dest dwords pack into
        # the low four words, source dwords into the high four.
        dest = dwords(0, 1, 0xFFFF, -1)
        source = dwords(0x10000, -0x80000000, 0x7FFFFFFF, 0x1234)
        self.assertEqual(self.step([0x66, 0x0F, 0x38, 0x2B, 0xC1], dest, source),
                         0x1234_FFFF_0000_FFFF_0000_FFFF_0001_0000)

    def test_packusdw_requires_66_prefix(self):
        for raw in ([0x0F, 0x38, 0x2B, 0xC1], [0xF2, 0x0F, 0x38, 0x2B, 0xC1],
                    [0xF3, 0x0F, 0x38, 0x2B, 0xC1]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)

    def test_existing_pack_forms_unchanged(self):
        # 66 0F 6B C1 packssdw and 66 0F 67 C1 packuswb still decode.
        self.assertEqual(x86_115.decode(window([0x66, 0x0F, 0x6B, 0xC1]), 0).op, "packssdw")
        self.assertEqual(x86_115.decode(window([0x66, 0x0F, 0x67, 0xC1]), 0).op, "packuswb")


if __name__ == "__main__":
    unittest.main()
