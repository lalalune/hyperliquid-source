import importlib.util, os, pathlib, sys, types, unittest
TOOL = "teardown_558f0_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(m)


class TestTeardown(unittest.TestCase):
    def test_rebound_mask64_refused(self):
        saved = m.MASK64
        try:
            m.MASK64 = 0
            with self.assertRaises(ValueError):
                m.teardown(None, 1, 0, None, None, None)
        finally:
            m.MASK64 = saved

    def test_well_formed_teardown(self):
        self.assertEqual(m.teardown(None, 1, 0, "a", None, None),
                         [("terminate",)])
        self.assertEqual(
            m.teardown("r", 0, 0, "a", None, "b"),
            [("release", "r"), ("sized_delete", "cell98", 8),
             ("cond_destroy", 0), ("delete_array", "38"),
             ("delete_array", "18")])


if __name__ == "__main__":
    unittest.main()
