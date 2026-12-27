import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import decimal_from_f64_115 as m
import fde_extents as fe
class _Insn:
    size = 1
class _Image:
    def fetch(self, va):
        return _Insn()
class T(unittest.TestCase):
    def test_duplicate_body_extent_refused(self):
        rows = [{"start": m.OUTER, "end": m.OUTER + 1},
                {"start": m.KERNEL, "end": m.KERNEL + 1},
                {"start": m.OUTER, "end": m.OUTER + 2}]
        orig = fe.fde_extents
        fe.fde_extents = lambda data: (None, rows, None)
        try:
            with self.assertRaises(Exception):
                m.program_extents(_Image(), b"")
        finally:
            fe.fde_extents = orig
if __name__ == "__main__":
    unittest.main()
