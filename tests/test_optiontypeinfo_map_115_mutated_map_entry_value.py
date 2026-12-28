import importlib.util, os, pathlib, unittest
TOOL = "optiontypeinfo_map_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_mutated_map_entry_value(self):
        orig = m.MAP["create_if_missing"]
        m.MAP["create_if_missing"] = (0x999, 0, "C")
        try:
            with self.assertRaises(ValueError):
                m.lookup("create_if_missing")
        finally:
            m.MAP["create_if_missing"] = orig

    def test_well_formed_control(self):
        self.assertEqual(m.lookup("create_if_missing"), (0, 0, "C"))
        self.assertEqual(m.offset_of("max_open_files"), 0x40)
        self.assertIsNone(m.lookup("no_such_option"))
