import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def decode(raw):
    data = bytes(raw) + bytes(32)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class InsnLengthTests(unittest.TestCase):
    def test_fifteen_bytes_still_decode(self):
        row = decode([0x66] * 14 + [0x90])
        self.assertEqual((row.op, row.size), ("nop", 15))
        row = decode([0x66] * 12 + [0x48, 0x89, 0xD8])
        self.assertEqual((row.op, row.size), ("mov", 15))

    def test_over_fifteen_bytes_refused(self):
        # x86 instructions are at most 15 bytes; longer encodings are
        # #UD even when every prefix is individually redundant.
        for raw in ([0x66] * 15 + [0x90],
                    [0x66] * 20 + [0x90],
                    [0x66] * 13 + [0x48, 0x89, 0xD8],
                    [0xF3] * 12 + [0xB8, 1, 0, 0, 0],
                    [0xF3] * 14 + [0x0F, 0x1F, 0x00]):
            with self.assertRaises(x86_115.EvidenceError, msg=str(raw)):
                decode(raw)


if __name__ == "__main__":
    unittest.main()
