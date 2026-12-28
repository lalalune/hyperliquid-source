import importlib.util, os, pathlib, unittest
TOOL = "list_string_teardown_59780_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _holder():
    return {"nodes": [("heap", 3)], "buffer": "heap", "count": 2}

class T(unittest.TestCase):
    def test_rebound_byte_count_helper(self):
        orig = m._byte_count
        m._byte_count = lambda holder: 999
        try:
            ops = m.list_string_teardown(_holder())
        finally:
            m._byte_count = orig
        self.assertIn(("memset_buffer", 16), ops)
        self.assertIn(("free_buffer", 16), ops)

    def test_well_formed_control(self):
        self.assertEqual(
            m.list_string_teardown(_holder()),
            [(0, "free_string", 4), (0, "free_node", 56),
             ("memset_buffer", 16), ("zero_slots", (16, 24)),
             ("free_buffer", 16)])
