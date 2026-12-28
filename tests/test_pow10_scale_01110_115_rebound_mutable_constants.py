import importlib.util, os, pathlib, unittest
TOOL = "pow10_scale_01110_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_rebound_div_magic_refused(self):
        old = m.DIV_MAGIC
        try:
            m.DIV_MAGIC = 0
            with self.assertRaises(ValueError):
                m.divmod_10000(123456)
        finally:
            m.DIV_MAGIC = old
    def test_control_divmod(self):
        self.assertEqual(m.divmod_10000(123456), (12, 3456))
