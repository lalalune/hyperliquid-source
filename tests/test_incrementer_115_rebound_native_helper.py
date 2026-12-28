import importlib.util, os, pathlib, unittest
TOOL = "incrementer_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_native_helper_zeroes_field(self):
        orig = m._native
        m._native = lambda value, mask, label: 0
        try:
            obj = {0x70: 41}
            self.assertEqual(m.increment_field70(obj), 42)
            self.assertEqual(obj[0x70], 42)
        finally:
            m._native = orig
    def test_well_formed_control(self):
        obj = {0x70: 0xFFFFFFFF}
        self.assertEqual(m.increment_field70(obj), 0)
        obj = {0x70: 5}
        self.assertIsNone(m.site_disposition(obj, 9))
        self.assertEqual(obj[0x70], 5)
