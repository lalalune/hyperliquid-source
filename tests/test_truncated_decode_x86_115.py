import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def short(raw):
    data = bytes(raw)
    return lambda va, count: data[va:va + count]


class TruncatedDecodeTests(unittest.TestCase):
    def test_complete_short_instruction_still_decodes(self):
        row = x86_115.decode(short([0x90]), 0)
        self.assertEqual((row.op, row.size), ("nop", 1))
        row = x86_115.decode(short([0x48, 0x89, 0xC0]), 0)
        self.assertEqual((row.op, row.size), ("mov", 3))

    def test_truncated_instruction_refused_cleanly(self):
        # A window that ends mid-instruction (section end) must raise
        # EvidenceError, not IndexError/struct.error from the decoder.
        for raw in ([], [0x48], [0x48, 0x89], [0x0F], [0x48, 0xB8, 0x01, 0x02],
                    [0xC8, 0x00], [0x0F, 0x38], [0x66] * 3):
            with self.assertRaises(x86_115.EvidenceError, msg=bytes(raw).hex()):
                x86_115.decode(short(raw), 0)


if __name__ == "__main__":
    unittest.main()
