import importlib.util, os, pathlib, unittest
TOOL = "twin_signed_field_getters_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_signed32_helper_substitutes_field_value(self):
        # Leaf A sign-extends the dword at inner+0x10 (raw
        # 0xffffffff is -1) and leaf B reads inner+0x28;
        # rebinding the module-level _signed32 helper must not
        # substitute an arbitrary value for either field.
        arg = {"field8": {"field10": 0xFFFFFFFF, "field28": 5}}
        original = m._signed32
        m._signed32 = lambda value, name: 12345
        try:
            self.assertEqual(m.leaf_a(arg), -1)
            self.assertEqual(m.leaf_b(arg), 5)
        finally:
            m._signed32 = original
    def test_well_formed_control(self):
        arg = {"field8": {"field10": 0xFFFFFFFF, "field28": 5}}
        self.assertEqual(m.leaf_a(arg), -1)
        self.assertEqual(m.leaf_b(arg), 5)
        outer = {"field788": {"field8f0": arg}}
        out = [0]
        self.assertEqual(m.getter_a(outer, out), 1)
        self.assertEqual(out, [-1])
        out = [0]
        self.assertEqual(m.getter_b(outer, out), 1)
        self.assertEqual(out, [5])
