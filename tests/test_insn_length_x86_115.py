import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class InsnLengthTests(unittest.TestCase):
    def test_exactly_15_bytes_still_decodes(self):
        row = x86_115.decode(window([0x66] * 14 + [0x90]), 0)
        self.assertEqual((row.op, row.size), ("nop", 15))
        row = x86_115.decode(window([0x66] * 12 + [0x48, 0x89, 0xC0]), 0)
        self.assertEqual((row.op, row.size), ("mov", 15))
        row = x86_115.decode(window([0x66] * 5 + [0x48, 0xB8] + [0] * 8), 0)
        self.assertEqual((row.op, row.size), ("mov", 15))

    def test_over_15_bytes_refused_cleanly(self):
        # x86 instructions are at most 15 bytes; longer encodings are
        # #UD, so decode must refuse them instead of executing a
        # 16-byte nop or crashing on the 16-byte window.
        for raw in ([0x66] * 15 + [0x90],
                    [0x66] * 20 + [0x90],
                    [0x66] * 13 + [0x48, 0x89, 0xC0],
                    [0x66] * 11 + [0x48, 0xB8] + [0] * 8,
                    [0xF3] * 14 + [0x0F, 0x1F, 0x00]):
            with self.assertRaises(x86_115.EvidenceError, msg=bytes(raw).hex()):
                x86_115.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
