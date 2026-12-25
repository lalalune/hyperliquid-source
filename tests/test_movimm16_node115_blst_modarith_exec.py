import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node115_blst_modarith_exec as target  # noqa: E402

class FakeImg:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16
    def byte(self, va):
        return self.buf[va - self.base]

class MovImm16BlstModarithTests(unittest.TestCase):
    def test_66_b8_reads_2_byte_immediate(self):
        cls = next(v for v in vars(target).values() if isinstance(v, type) and hasattr(v, "decode") and hasattr(v, "step"))
        m = cls.__new__(cls)
        m.image = FakeImg(b"\x66\xb8\x34\x12\xc3")
        m.patches = {}
        length, name, ops = m.decode(0x1000)
        self.assertEqual(length, 4)
        self.assertEqual(name, "mov")
        self.assertEqual(ops[1], ("i", 0x1234))
        self.assertEqual(ops[2], 16)

        m.image = FakeImg(b"\x66\x48\xb8\x88\x77\x66\x55\x44\x33\x22\x11")
        length64, _, ops64 = m.decode(0x1000)
        self.assertEqual(length64, 11)
        self.assertEqual(ops64[1], ("i", 0x1122334455667788))
        self.assertEqual(ops64[2], 64)

if __name__ == "__main__":
    unittest.main()
