import importlib.util, os, pathlib, unittest
TOOL = "ingest_behind_check_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _case():
    source = {"struct40": {"count": 2,
              "link": {"selector": object(), "array": [[1], [0]]}}}
    third = {"f20": 0, "f28": 8, "f40": 0, "f48": 8, "f390": None}
    return source, third, (lambda *args: 0), {}

class T(unittest.TestCase):
    def test_rebound_wrapper_value_gates_clean_input(self):
        source, third, selector, status = _case()
        orig = m.wrapper_value
        m.wrapper_value = lambda *args: 0
        try:
            m.check_ingest_behind(source, third, selector, status)
        finally:
            m.wrapper_value = orig
        self.assertEqual(status["code"], 0)
        self.assertEqual(third["f390"], 1)
    def test_well_formed_control(self):
        source, third, selector, status = _case()
        m.check_ingest_behind(source, third, selector, status)
        self.assertEqual(status["code"], 0)
        self.assertEqual(third["f390"], 1)
