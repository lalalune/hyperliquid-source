import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import decimal_amount_scaler_115 as m
class _Insn:
    size = 1
class _Image:
    def fetch(self, va):
        return _Insn()
class T(unittest.TestCase):
    def test_duplicate_body_extent_refused(self):
        rows = [{"start": s, "end": s + 1} for s in m.FUNCTIONS]
        rows.append({"start": m.FUNCTIONS[0], "end": m.FUNCTIONS[0] + 2})
        orig = m.fe.fde_extents
        m.fe.fde_extents = lambda data: (None, rows, None)
        try:
            with self.assertRaises(Exception):
                m.program_extents(_Image(), b"")
        finally:
            m.fe.fde_extents = orig
if __name__ == "__main__":
    unittest.main()
