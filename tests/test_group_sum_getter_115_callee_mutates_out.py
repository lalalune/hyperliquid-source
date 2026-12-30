import importlib.util, os, pathlib, unittest
TOOL = "group_sum_getter_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def _obj(self):
        return {"addr": 0x1000, "field10": {"addr": 0x2000, "field8c0": 7},
                "vec_begin": 0, "vec_end": 0, "field70": 1,
                "inline_descs": [(1, [{"field28": 3}])], "vec_descs": []}
    def test_defect(self):
        out = [None]
        def callee(*args):
            out.clear()
            return 5
        self.assertEqual(m.getter(None, out, self._obj(), callee), 1)
        self.assertEqual(out, [5])
    def test_control(self):
        out = [None]
        self.assertEqual(m.getter(None, out, self._obj(), lambda *a: 5), 1)
        self.assertEqual(out, [5])

if __name__ == "__main__":
    unittest.main()
