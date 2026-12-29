import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, n: data[va:va + n], 0)


class IgnoredRexTests(unittest.TestCase):
    def test_rex_before_legacy_prefix_is_ignored(self):
        # REX only takes effect immediately before the opcode byte;
        # a following legacy prefix makes it ignored, so 48 66 89 d8
        # is mov ax, bx (16-bit), not a 64-bit move or undecodable.
        row = dec([0x48, 0x66, 0x89, 0xD8])
        self.assertEqual((row.op, row.a, row.b, row.width, row.size),
                         ("mov", ("r", 0), ("r", 3), 2, 4))
        row = dec([0x48, 0xF3, 0x89, 0xD8])  # rep mov eax, ebx
        self.assertEqual((row.op, row.width, row.size), ("mov", 4, 4))

    def test_only_last_rex_counts(self):
        # 49 48 89 d8: the first REX (W+B) is ignored, 48 applies.
        row = dec([0x49, 0x48, 0x89, 0xD8])
        self.assertEqual((row.a, row.b, row.width), (("r", 0), ("r", 3), 8))
        # 48 49 89 d8: 49 (W+B) applies, destination is r8.
        row = dec([0x48, 0x49, 0x89, 0xD8])
        self.assertEqual((row.a, row.b, row.width), (("r", 8), ("r", 3), 8))

    def test_rex_after_legacy_prefix_still_applies(self):
        for raw in ([0x66, 0x48, 0x89, 0xD8], [0x48, 0x66, 0x48, 0x89, 0xD8]):
            row = dec(raw)
            self.assertEqual((row.op, row.width, row.size),
                             ("mov", 8, len(raw)), raw)

    def test_ignored_rex_restores_high_byte_registers(self):
        # 48 f3 88 e0 is mov al, ah; an effective REX would make the
        # source spl instead.
        row = dec([0x48, 0xF3, 0x88, 0xE0])
        self.assertEqual((row.a, row.b, row.width), (("r", 0), ("h", 0), 1))
        row = dec([0x48, 0x88, 0xE0])
        self.assertEqual(row.b, ("r", 4))

    def test_encoding_rex_matches_decode(self):
        raw = [0x48, 0x66, 0x89, 0xD8]
        row = dec(raw)
        machine = x86_115.Machine(None)
        machine.read_code = lambda va, n: bytes(raw)[:n]
        self.assertEqual(machine.encoding_rex(row), 0)


if __name__ == "__main__":
    unittest.main()
