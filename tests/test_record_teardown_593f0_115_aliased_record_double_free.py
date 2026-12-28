import importlib.util, os, pathlib, unittest
TOOL = "record_teardown_593f0_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_aliased_record_double_free(self):
        el = [("heap", 3), ("short",), ("short",), ("short",)]
        with self.assertRaises(ValueError):
            m.record_teardown({"elements": [el, el], "buffer": 0x260})
    def test_control_distinct_equal_records(self):
        mk = lambda: [("heap", 3), ("short",), ("short",), ("short",)]
        ops = m.record_teardown({"elements": [mk(), mk()], "buffer": 0x260})
        self.assertEqual(ops[-1], ("free_buffer", 0x260))
        self.assertEqual(len(ops), 9)
if __name__ == "__main__": unittest.main()
