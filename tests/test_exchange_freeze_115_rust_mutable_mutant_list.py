import importlib.util, os, pathlib, unittest
TOOL = "exchange_freeze_115_rust"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_a_control(self):
        self.assertEqual(len(m.MUTATIONS), 5)
        self.assertEqual(m.MUTATIONS[0][0], "first-gate-order")
    def test_z_mutable_mutants(self):
        with self.assertRaises((AttributeError, TypeError)):
            m.MUTATIONS.clear()
if __name__ == "__main__":
    unittest.main()
