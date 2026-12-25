import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_tag_tables_115 as target  # noqa: E402

class FakeImg:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16
    def byte(self, va):
        return self.buf[va - self.base]
    def read(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]

class ActionTagMovsxdTests(unittest.TestCase):
    def test_63_without_rex_w_zero_extends_instead_of_sign_extending(self):
        cls = next(v for v in vars(target).values() if isinstance(v, type) and hasattr(v, "ea") and hasattr(v, "step"))
        import types
        m = cls.__new__(cls)
        m.mem = types.SimpleNamespace(image=FakeImg(b"\x63\xc1"))
        m.r = [0] * 16
        m.r[0] = 0x1122_3344_5566_7788
        m.r[1] = 0xDEAD_BEEF_8000_0001
        m.rip = 0x1000
        m.step()
        self.assertEqual(m.r[0], 0x0000_0000_8000_0001)

        m64 = cls.__new__(cls)
        m64.mem = types.SimpleNamespace(image=FakeImg(b"\x48\x63\xc1"))
        m64.r = [0] * 16
        m64.r[1] = 0x0000_0000_8000_0001
        m64.rip = 0x1000
        m64.step()
        self.assertEqual(m64.r[0], 0xFFFF_FFFF_8000_0001)

if __name__ == "__main__":
    unittest.main()
