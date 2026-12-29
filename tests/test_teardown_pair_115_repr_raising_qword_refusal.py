import importlib.util, os, pathlib, unittest
TOOL = "teardown_pair_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        class Evil:
            def __repr__(self): raise RuntimeError("boom")
        with self.assertRaises(ValueError):
            m.release_storage({0: Evil(), 0x10: 24})
    def test_control(self):
        self.assertEqual(m.release_storage({0: 16, 0x10: 24}), (16, 8))
        self.assertIsNone(m.release_storage({0: 0}))

if __name__ == "__main__":
    unittest.main()
