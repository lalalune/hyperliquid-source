import importlib.util, os, pathlib, unittest
TOOL = "plain_field_getters_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _outer():
    return {"field788": {"field30": {"fieldb30": 0, "field1008": 0},
                         "field8e8": {"fieldcd0": 0, "fielda70": 0, "fielda78": 0},
                         "field928": 0x1234}}
class T(unittest.TestCase):
    def test_defect_rebound_mask64_refused(self):
        old = m.MASK64
        try:
            m.MASK64 = 0
            with self.assertRaises(ValueError):
                m.getter_f(_outer(), [0])
        finally:
            m.MASK64 = old
    def test_control_getter_f(self):
        out = [0]
        self.assertEqual(m.getter_f(_outer(), out), 1)
        self.assertEqual(out, [0x1234])
