import importlib.util, os, pathlib, unittest
TOOL = "string_field_refresh_54d10_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        dest = {"data": b"old", "heap": False, "capacity": None}
        produced = {"data": b"x", "heap": True, "capacity": -1}
        with self.assertRaises(ValueError):
            m.assign_produced(dest, produced)
    def test_control(self):
        dest = {"data": b"old", "heap": True, "capacity": 10}
        produced = {"data": b"x", "heap": True, "capacity": 5}
        new_dest, frees = m.assign_produced(dest, produced)
        self.assertEqual(new_dest, produced)
        self.assertEqual(frees, [("old", 11)])

if __name__ == "__main__":
    unittest.main()
