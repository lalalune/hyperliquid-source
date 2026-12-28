import importlib.util
import pathlib
import unittest


def _load():
    path = pathlib.Path(__file__).resolve().parents[1] / "tools" / "node_tree_teardown_55aa0_115.py"
    spec = importlib.util.spec_from_file_location("node_tree_teardown_55aa0_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NodeTreePayloadAliasTest(unittest.TestCase):
    def test_payload_aliasing_a_tree_node_refuses_before_emit(self):
        m = _load()
        # Self-payload: released through 0x5d350c0 and then
        # sized-deleted as the same 0x38 node allocation.
        node = m.Node()
        node.payload = node
        # Descendant payload: released after the descendant was
        # already freed. Sibling payload: released before the
        # sibling node itself is freed.
        leaf = m.Node(payload="leaf")
        descendant = m.Node(payload=leaf, down=leaf)
        sibling = m.Node(payload="sibling")
        via_sibling = m.Node(payload=sibling, next=sibling)
        for root in (node, descendant, via_sibling):
            events = []
            with self.assertRaises(ValueError):
                m.destroy(root, events.append)
            self.assertEqual(events, [])

    def test_shared_and_foreign_payload_control(self):
        m = _load()
        # A shared refcounted payload is released once per owner,
        # and a foreign Node identity token (not in the tree) is
        # released unchanged; post-order is unchanged.
        shared = object()
        foreign = m.Node(payload="foreign")
        root = m.Node(payload=shared, down=m.Node(payload=foreign))
        root.next = m.Node(payload=shared)
        events = []
        m.destroy(root, events.append)
        self.assertEqual([e[0] for e in events],
                         ["release", "free", "release", "free",
                          "release", "free"])
        self.assertIs(events[0][1], foreign)
        self.assertIs(events[2][1], shared)
        self.assertIs(events[4][1], shared)
        self.assertEqual(m.destroy(None, events.append), None)


if __name__ == "__main__":
    unittest.main()
