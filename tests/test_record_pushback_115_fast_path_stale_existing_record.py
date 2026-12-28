import importlib.util, os, pathlib, unittest
TOOL = "record_pushback_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_fast_path_validates_existing(self):
        v = m.RecordVector(); v.push_back("a", 1, 2); v.capacity = 10
        v.items[0].key = 123; v.items[0].a = True
        with self.assertRaises((TypeError, ValueError)):
            v.push_back("b", 3, 4)
        self.assertEqual(len(v.items), 1)
    def test_control(self):
        v = m.RecordVector()
        self.assertEqual(v.push_back("a", 1, 2), "growth")
        v.capacity = 10
        self.assertEqual(v.push_back("b", 3, 4), "fast")
        self.assertEqual([r.as_tuple() for r in v.items], [("a",1,2),("b",3,4)])
if __name__ == "__main__": unittest.main()
