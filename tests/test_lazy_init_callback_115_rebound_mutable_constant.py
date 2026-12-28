import importlib.util, os, pathlib, unittest
TOOL = "lazy_init_callback_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_rebound_mask64_foreign_width(self):
        old = m.MASK64
        try:
            m.MASK64 = 0xFF
            inner = {"first": 1, "field18": 0x1234}
            m.callback(inner, 1)
            self.assertEqual(inner["field18"], 0x1233)
        finally:
            m.MASK64 = old
    def test_control(self):
        inner = {"first": 1, "field18": 10}
        m.callback(inner, 3)
        self.assertEqual(inner["field18"], 7)
        holder = {"inner": {"first": 1, "field18": 10}, "cb_arg": 4, "flag10": 0}
        m.lazy_init(holder)
        self.assertEqual(holder["flag10"], 1)
        self.assertEqual(holder["inner"]["field18"], 6)
if __name__ == "__main__": unittest.main()
