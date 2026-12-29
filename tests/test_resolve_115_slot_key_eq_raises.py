import importlib.util, os, pathlib, unittest
TOOL = "resolve_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class _EvilKey:
    def __hash__(self):
        return hash("evil")
    def __eq__(self, other):
        raise RuntimeError("eq boom")

class T(unittest.TestCase):
    def test_defect(self):
        obj = {"sub": {"default": 7}, _EvilKey(): 1}
        self.assertEqual(m.resolve(obj, 0, None), 1)
        self.assertEqual(obj["slot_0x10"], 7)
        self.assertEqual(obj["slot_0x38"], 7)
    def test_control(self):
        obj = {"sub": {"default": 0}}
        self.assertEqual(m.resolve(obj, 0, None), 0)
        self.assertEqual(obj["slot_0x10"], 0)

if __name__ == "__main__":
    unittest.main()
