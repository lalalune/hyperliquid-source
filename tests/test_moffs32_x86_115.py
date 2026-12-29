import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, n: data[va:va + n], 0)


class Moffs32Tests(unittest.TestCase):
    def test_address_size_prefix_gives_moffs32(self):
        # 67 a1 <imm32>: mov eax, [0x12345678]; the 32-bit address
        # zero-extends, it is not a 64-bit immediate.
        row = dec([0x67, 0xA1, 0x78, 0x56, 0x34, 0x12])
        self.assertEqual((row.op, row.a, row.b, row.width, row.size),
                         ("mov", ("r", 0),
                          ("m", None, None, 1, 0x12345678, False), 4, 6))

    def test_moffs32_address_zero_extends(self):
        row = dec([0x67, 0xA1, 0xFF, 0xFF, 0xFF, 0xFF])
        self.assertEqual(row.b[4], 0xFFFFFFFF)

    def test_rex_w_and_byte_forms_with_moffs32(self):
        row = dec([0x67, 0x48, 0xA1, 0x78, 0x56, 0x34, 0x12])
        self.assertEqual((row.width, row.size, row.b[4]), (8, 7, 0x12345678))
        row = dec([0x67, 0xA0, 0x78, 0x56, 0x34, 0x12])  # mov al, moffs32
        self.assertEqual((row.a, row.width, row.size), (("r", 0), 1, 6))
        row = dec([0x67, 0xA3, 0x78, 0x56, 0x34, 0x12])  # mov moffs32, eax
        self.assertEqual((row.a[4], row.b, row.width), (0x12345678, ("r", 0), 4))

    def test_plain_moffs64_unchanged(self):
        row = dec([0xA1, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0])
        self.assertEqual((row.b[4], row.width, row.size), (0x12345678, 4, 9))

    def test_address_size_elsewhere_still_refused(self):
        # 32-bit addressing for other forms is not modeled; refusing
        # beats silently ignoring the prefix.
        for raw in ([0x67, 0x89, 0xD8], [0x67, 0xE2, 0x00]):
            with self.assertRaises(x86_115.EvidenceError, msg=str(raw)):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
