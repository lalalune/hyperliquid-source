import importlib.util, os, pathlib, unittest
TOOL = "chain_reset_dispatch_4dc00_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
def _run(value):
    return m.run(0x1000, object(), 7, m.FourthStruct(None),
                 lambda t: m.LookupResult(1, 5), lambda a: None,
                 lambda o: m.ProduceResult(9), lambda a: None,
                 lambda *a: value, lambda a: None)
class T(unittest.TestCase):
    def test_non_acquired_return_is_eax_width(self):
        self.assertEqual(_run(2 ** 32 + 5)[0], 5)
        with self.assertRaises(m.ModelError):
            _run("x")
    def test_control(self):
        self.assertEqual(_run(7)[0], 7)
if __name__ == "__main__":
    unittest.main()
