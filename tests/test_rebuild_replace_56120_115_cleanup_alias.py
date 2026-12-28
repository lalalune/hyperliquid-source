import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "rebuild_replace_56120_115", tools / "rebuild_replace_56120_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CleanupAliasTest(unittest.TestCase):
    def test_aliased_slots_without_counts_refused_up_front(self):
        m = _load()
        ref = m.Ref("shared", owners=1)
        dest = m.Dest(a1=ref, b1=ref, owner=ref)
        events = []
        with self.assertRaises(ValueError):
            m.cleanup_resume(dest, events)
        self.assertEqual(ref.owners, 1)
        self.assertFalse(ref.destroyed)
        self.assertEqual(events, [])

    def test_aliased_slots_with_counts_release_fully(self):
        m = _load()
        ref = m.Ref("shared", owners=3)
        dest = m.Dest(a1=ref, b1=ref, owner=ref)
        events = []
        m.cleanup_resume(dest, events)
        self.assertEqual(ref.owners, 0)
        self.assertTrue(ref.destroyed)
        self.assertEqual(events[-1], ("unwind_resume",))


if __name__ == "__main__":
    unittest.main()
