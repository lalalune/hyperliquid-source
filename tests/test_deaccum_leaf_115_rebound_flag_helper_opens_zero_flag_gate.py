import importlib.util, os, pathlib, unittest
TOOL = "deaccum_leaf_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
class T(unittest.TestCase):
    def test_rebound_flag_helper_opens_zero_flag_gate(self):
        # A zero b5 flag byte returns False and leaves every
        # counter untouched; rebinding the module-level _flag
        # helper must not open the gate in either entry point.
        base = {"fb0": 10, "fb8": 10, "fc0": 10}
        obj = {"ff0": 10, "ff8": 10, "1000": 10}
        element = {"b5": 0, "80": 1, "88": 2}
        original = m._flag
        m._flag = lambda value: 1
        try:
            self.assertFalse(m.deaccumulate(base, element))
            self.assertEqual(base, {"fb0": 10, "fb8": 10, "fc0": 10})
            self.assertFalse(m.deaccumulate_from_obj(obj, element))
            self.assertEqual(obj, {"ff0": 10, "ff8": 10, "1000": 10})
        finally:
            m._flag = original
    def test_well_formed_control(self):
        base = {"fb0": 10, "fb8": 10, "fc0": 10}
        self.assertTrue(m.deaccumulate(base, {"b5": 1, "80": 1, "88": 2}))
        self.assertEqual(base, {"fb0": 11, "fb8": 8, "fc0": 9})
        base = {"fb0": 10, "fb8": 10, "fc0": 10}
        self.assertFalse(m.deaccumulate(base, {"b5": 0, "80": 1, "88": 2}))
        self.assertEqual(base, {"fb0": 10, "fb8": 10, "fc0": 10})
        obj = {"ff0": 10, "ff8": 10, "1000": 10}
        self.assertTrue(m.deaccumulate_from_obj(obj, {"b5": 1, "80": 1, "88": 2}))
        self.assertEqual(obj, {"ff0": 11, "ff8": 8, "1000": 9})
