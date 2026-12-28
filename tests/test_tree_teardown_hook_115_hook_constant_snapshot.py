import importlib.util
import pathlib
import unittest


def _load():
    path = pathlib.Path(__file__).resolve().parents[1] / "tools" / "tree_teardown_hook_115.py"
    spec = importlib.util.spec_from_file_location("tree_teardown_hook_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TreeTeardownHookConstantSnapshotTest(unittest.TestCase):
    def test_hook_rebinding_globals_cannot_change_later_hooks_or_sizes(self):
        m = _load()
        calls = []

        def hook(member, member_again, third):
            calls.append(third)
            m._HOOK_THIRD_ARG = 99
            m._DELETED_SIZE = 999
            m._MASK64 = 0

        first = m.Node("a", hook=hook)
        second = m.Node("b", hook=lambda x, y, third: calls.append(third))
        first.next = second
        try:
            events = m.destroy_chain(first)
        finally:
            m._HOOK_THIRD_ARG = 3
            m._DELETED_SIZE = 0x48
            m._MASK64 = (1 << 64) - 1
        # Both hooks are actually called with the pinned third
        # argument 3, the recorded hook events match the actual
        # invocations, and every node delete stays 0x48.
        self.assertEqual(calls, [3, 3])
        self.assertEqual(events, [("hook", "a", 3), ("node", "a", 0x48),
                                  ("hook", "b", 3), ("node", "b", 0x48)])

    def test_well_formed_chain_control(self):
        m = _load()
        calls = []
        child = m.Node("child", hook=lambda x, y, t: calls.append(("child", x is y, t)))
        parent = m.Node("parent", hook=lambda x, y, t: calls.append(("parent", x is y, t)),
                        child=child)
        sibling = m.Node("sibling")
        parent.next = sibling
        events = m.destroy_chain(parent)
        self.assertEqual(calls, [("child", True, 3), ("parent", True, 3)])
        self.assertEqual(events, [("hook", "child", 3), ("node", "child", 0x48),
                                  ("hook", "parent", 3), ("node", "parent", 0x48),
                                  ("node", "sibling", 0x48)])
        self.assertEqual(m.destroy_chain(None), [])


if __name__ == "__main__":
    unittest.main()
