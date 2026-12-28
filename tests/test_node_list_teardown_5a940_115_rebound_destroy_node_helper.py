import importlib.util, os, pathlib, unittest
TOOL = "node_list_teardown_5a940_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_destroy_node_helper(self):
        orig = m.destroy_node
        m.destroy_node = lambda: []
        try:
            ops = m.destroy_holder([object(), object()], "heap", 2)
        finally:
            m.destroy_node = orig
        self.assertEqual(ops.count(("free_node", 0x38)), 2)

    def test_well_formed_control(self):
        self.assertEqual(
            m.destroy_holder([object(), object()], "heap", 2),
            [("free_node", 0x38), ("free_node", 0x38),
             ("memset_buffer", 16),
             ("zero_fields", ["+0x10", "+0x18"]),
             ("free_buffer", 16)])
