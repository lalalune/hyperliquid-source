import importlib.util, os, pathlib, unittest
TOOL = "sorted_unique_clear_50470_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _obj(chain):
    return {"flag": True, "pairs": [(1, 1)], "capacity_bytes": 16,
            "buffer_present": True, "head": "h", "head_args": (0, 0),
            "chain": chain}
def _tracker():
    return {"disposed": [], "head_calls": [], "chain_calls": [],
            "chain_deleted": []}

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.clear_container(_obj([{"func": None, "args": (0, 0)}]), _tracker())
    def test_control(self):
        tracker = _tracker()
        out = m.clear_container(_obj([{"func": "f", "args": (0, 0)}]), tracker)
        self.assertEqual(out, {"freed_bytes": 16, "tail": True})
        self.assertEqual(tracker["disposed"], [(1, 1)])
        self.assertEqual(tracker["chain_calls"], [("f", 0, 0)])

if __name__ == "__main__":
    unittest.main()
