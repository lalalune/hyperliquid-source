import importlib.util, os, pathlib, unittest
TOOL = "bytewise_reverse_factories115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_failed_attempt_is_counted(self):
        f = m.make_factory("bytewise", fail_alloc=True)
        with self.assertRaises(m.GuardAbort):
            f.call()
        self.assertEqual(f.allocations, 1)
        f.fail_alloc = False
        self.assertIs(f.call(), f.instance)
        self.assertEqual(f.allocations, 2)
    def test_control(self):
        f = m.make_factory("reverse")
        self.assertIs(f.call(), f.call())
        self.assertEqual(f.allocations, 1)
        self.assertEqual(f.guard, 1)
if __name__ == "__main__":
    unittest.main()
