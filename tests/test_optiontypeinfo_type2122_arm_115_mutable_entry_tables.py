import importlib.util, os, pathlib, unittest
TOOL = "optiontypeinfo_type2122_arm_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_p = types.ModuleType("options_string_parser_115")
_p.parse = lambda value: (0, "", {})
sys.modules["options_string_parser_115"] = _p
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_appending_foreign_entry_does_not_rewrite_map(self):
        m.TYPE22_ENTRIES.append(
            ("DBOptions", "evil_option", 22, 0, 0x0, 0x400))
        try:
            self.assertIsNone(m.entry_by_name("evil_option"))
        finally:
            m.TYPE22_ENTRIES.pop()
    def test_well_formed_control(self):
        self.assertEqual(m.entry_by_name("comparator")["offset"], 0x8)
        self.assertTrue(m.reaches_arm("comparator"))
