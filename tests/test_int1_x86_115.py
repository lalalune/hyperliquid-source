import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[:count]


class Int1Tests(unittest.TestCase):
    def test_int1_decodes(self):
        # F1 is INT1/ICEBP, the one-byte #DB trap, like CC INT3.
        row = x86_115.decode(window([0xF1]), 0)
        self.assertEqual((row.op, row.size), ("int1", 1))

    def test_int1_halts_like_int3(self):
        machine = x86_115.Machine(None)
        with self.assertRaises(x86_115.Halt):
            machine.step(x86_115.decode(window([0xF1]), 0x1000))


if __name__ == "__main__":
    unittest.main()
