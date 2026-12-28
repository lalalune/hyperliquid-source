import importlib.util, os, pathlib, unittest
TOOL = "compaction_dump_66e0_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_rebound_mask64_in_i64(self):
        saved = m.MASK64
        try:
            m.MASK64 = 0xFF
            with self.assertRaisesRegex(ValueError, "pinned"):
                m.i64(0x1FF)
            with self.assertRaisesRegex(ValueError, "pinned"):
                m.u64_to_double(0x1FF)
        finally:
            m.MASK64 = saved
    def test_control(self):
        self.assertEqual(m.i64(-1), -1)
        self.assertEqual(m.i64((1 << 64) - 1), -1)
        self.assertEqual(m.u64_to_double(3), 3.0)
        self.assertEqual(m.to_decimal(12345), "12345")
if __name__ == "__main__": unittest.main()
