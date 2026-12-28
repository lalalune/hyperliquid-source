import importlib.util, os, pathlib, unittest
TOOL = "recursive_teardown_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_entry_slots_skips_child_and_sibling(self):
        # Teardown deletes the child chain first, then the node,
        # then its sibling; rebinding the module-level
        # _entry_slots helper to report (None, None) must not
        # skip the child and sibling deletes.
        nodes = {"a": {"next": "b", "child": "c"},
                 "b": {"next": None, "child": None},
                 "c": {"next": None, "child": None}}
        original = m._entry_slots
        m._entry_slots = lambda entry, node: (None, None)
        try:
            self.assertEqual(m.teardown("a", nodes), ["c", "a", "b"])
        finally:
            m._entry_slots = original
    def test_well_formed_control(self):
        nodes = {"a": {"next": "b", "child": "c"},
                 "b": {"next": None, "child": None},
                 "c": {"next": None, "child": None}}
        self.assertEqual(m.teardown("a", nodes), ["c", "a", "b"])
        self.assertEqual(m.teardown(None, nodes), [])
        with self.assertRaises(ValueError):
            m.teardown("missing", nodes)
