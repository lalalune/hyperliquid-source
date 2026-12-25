import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_prior_key_wrapper_115 as target  # noqa: E402

class FakeCode:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16
    def byte_at(self, va):
        return self.buf[va - self.base]

class MovImm16ActionPriorTests(unittest.TestCase):
    def test_66_b8_reads_2_byte_imm_and_preserves_upper_48_bits(self):
        cls = next(v for v in vars(target).values() if isinstance(v, type) and hasattr(v, "setr") and hasattr(v, "imm"))
        m = cls.__new__(cls)
        m.code = FakeCode(b"\x66\xb8\x34\x12\x90")
        m.rip = 0x1000
        m.steps = 0
        m.r = [0] * 16
        m.r[0] = 0x1122_3344_5566_7788
        m.step()
        self.assertEqual(m.rip, 0x1004)
        self.assertEqual(m.r[0], 0x1122_3344_5566_1234)

if __name__ == "__main__":
    unittest.main()
