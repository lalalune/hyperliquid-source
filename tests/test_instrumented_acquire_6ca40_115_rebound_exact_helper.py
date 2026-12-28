import importlib.util, os, pathlib, unittest
TOOL = "instrumented_acquire_6ca40_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _run():
    obj = {"ctx": None, "flag_nonzero": False, "type_code": 0x34}
    hooks = {"tls_byte": 5, "counter": [10],
             "now": iter([100, 130]).__next__}
    return m.acquire(obj, hooks)

class T(unittest.TestCase):
    def test_rebound_exact_helper(self):
        orig = m._exact
        m._exact = lambda value, mask, name: 0
        try:
            result = _run()
        finally:
            m._exact = orig
        self.assertEqual(result["events"],
                         ["prologue", "begin", "now", "lock", "now"])
        self.assertTrue(result["record_flag"])
        self.assertTrue(result["guard_dispose_on_unwind"])
        self.assertEqual(result["counter"], 40)

    def test_well_formed_control(self):
        result = _run()
        self.assertEqual(result["events"],
                         ["prologue", "begin", "now", "lock", "now"])
        self.assertTrue(result["record_flag"])
        self.assertEqual(result["counter"], 40)
