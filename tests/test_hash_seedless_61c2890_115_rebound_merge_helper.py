import importlib.util, os, pathlib, unittest
TOOL = "hash_seedless_61c2890_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_merge_helper_forges_hash(self):
        data = bytes(range(256))[:241]
        expected = m.hash_seedless(data)
        orig = m._merge
        m._merge = lambda acc, start: 0
        try:
            self.assertEqual(m.hash_seedless(data), expected)
        finally:
            m._merge = orig
    def test_well_formed_control(self):
        data = bytes(range(256))[:241]
        result = m.hash_seedless(data)
        self.assertEqual(result, m.hash_seedless(data))
        self.assertEqual(len(m.final_acc(data)), 8)
