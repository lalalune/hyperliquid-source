import importlib.util, os, pathlib, unittest
TOOL = "rmp_signable_window"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        node = {}
        node["self"] = node
        with self.assertRaises(AssertionError):
            m.flatten(node, (), [])
    def test_control(self):
        out = []
        m.flatten({"a": {"b": 1}, "c": "x"}, (), out)
        self.assertEqual(out, [(("a", "b"), 1), (("c",), "x")])

if __name__ == "__main__":
    unittest.main()
