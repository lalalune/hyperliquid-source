import importlib.util, os, pathlib, unittest
TOOL = "foundation_literal_inventory"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        deep = {}
        cur = deep
        for _ in range(5000):
            cur['x'] = {}
            cur = cur['x']
        self.assertFalse(m._exact_equal(deep, deep))
    def test_control(self):
        self.assertTrue(m._exact_equal({'a': [1, 'x']}, {'a': [1, 'x']}))

if __name__ == "__main__":
    unittest.main()
