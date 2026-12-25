"""Cleanup/cycle safety for filter-policy dispatch + fragmented tombstones (#115)."""
import os
import sys
import types
import unittest

for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import filter_policy_dispatch_115 as fp
import fragmented_range_tombstones_115 as fr


class TestFilterCleanup(unittest.TestCase):
    def test_lookup_parent_cycle_refused(self):
        reg = fp.ObjectRegistry()
        reg.parent = reg
        with self.assertRaises(ValueError):
            fp.lookup(reg, "FilterPolicy")
        a, b = fp.ObjectRegistry(), fp.ObjectRegistry()
        a.parent, b.parent = b, a
        with self.assertRaises(ValueError):
            fp.lookup(a, "FilterPolicy")
        # Control: acyclic parent chain still resolves.
        parent = fp.ObjectRegistry()
        parent.add_library(fp.policy_library())
        child = fp.ObjectRegistry(parent=parent)
        self.assertIsNotNone(fp.lookup(child, "FilterPolicy"))
        self.assertIsNone(fp.lookup(fp.ObjectRegistry(), "FilterPolicy"))

    def _tracked_registry(self, events):
        class TrackedRecord(fp.FactoryRecord):
            def clone(self):
                return TrackedRecord(self.manager, self.invoker, self.functor)
            def destroy(self):
                events.append("record_destroy")
        lib = fp.ObjectLibrary("policy")
        entry = fp.FactoryEntry("FilterPolicy", [], fp.FIXTURE_INVOKER,
                                fp.FIXTURE_MANAGER)
        entry.record = TrackedRecord(fp.FIXTURE_MANAGER, fp.FIXTURE_INVOKER)
        lib.entries[fp.TYPE_FILTER_POLICY] = [entry]
        reg = fp.ObjectRegistry()
        reg.add_library(lib)
        return reg

    def test_dispatch_raising_creator_still_cleans_up(self):
        events = []
        reg = self._tracked_registry(events)

        class TrackedObj:
            def destroy(self):
                events.append("raw_slot_destroy")

        def raising_creator(record, name, raw_slot, message_slot):
            raw_slot[0] = TrackedObj()
            raise RuntimeError("creator blew up")

        slot = fp.SharedSlot()
        with self.assertRaises(RuntimeError):
            fp.dispatch(reg, "FilterPolicy", slot,
                        {fp.FIXTURE_INVOKER: raising_creator})
        self.assertEqual(events, ["record_destroy", "raw_slot_destroy"])
        self.assertIsNone(slot.object)
        # Missing invoker entry also destroys the cloned record.
        events.clear()
        with self.assertRaises(KeyError):
            fp.dispatch(reg, "FilterPolicy", fp.SharedSlot(), {})
        self.assertEqual(events, ["record_destroy"])
        # Control: normal creator still succeeds.
        status, slot2 = fp.dispatch(reg, "FilterPolicy", fp.SharedSlot(),
                                    fp.DEFAULT_INVOKERS)
        self.assertEqual(status.code, fp.K_OK)
        self.assertIsNotNone(slot2.object)

    def test_release_raising_dispose_still_destroys(self):
        # Fast path (1, 1).
        cb = fp.ControlBlock("p")
        def boom(control):
            raise RuntimeError("dispose blew up")
        cb.on_dispose = boom
        slot = fp.SharedSlot()
        slot.store("p", cb)
        with self.assertRaises(RuntimeError):
            slot.release()
        self.assertEqual((cb.use_count, cb.weak_count), (0, 0))
        self.assertTrue(cb.disposed and cb.destroyed)
        # Cold path (1, 2): weak must still decrement.
        cb2 = fp.ControlBlock("q")
        cb2.weak_count = 2
        cb2.on_dispose = boom
        slot2 = fp.SharedSlot()
        slot2.store("q", cb2)
        with self.assertRaises(RuntimeError):
            slot2.release()
        self.assertEqual((cb2.use_count, cb2.weak_count), (0, 1))
        self.assertTrue(cb2.disposed)
        self.assertFalse(cb2.destroyed)
        # Control: quiet dispose unchanged.
        cb3 = fp.ControlBlock("r")
        slot3 = fp.SharedSlot()
        slot3.store("r", cb3)
        slot3.release()
        self.assertTrue(cb3.disposed and cb3.destroyed)


class TestFragmentedCleanup(unittest.TestCase):
    def test_cleanable_raising_callback_not_rerun(self):
        seen = []
        c = fr.Cleanable()
        c.fn = lambda a, b: seen.append("head")
        c.arg1, c.arg2 = "A", "B"
        def bad(a, b):
            seen.append("bad")
            raise RuntimeError("chain blew up")
        c.chain = [(bad, "C", "D"),
                   (lambda a, b: seen.append("tail"), "E", "F")]
        with self.assertRaises(RuntimeError):
            c.do_cleanup([])
        self.assertEqual(seen, ["head", "bad"])
        # Retry drains only the node that never ran.
        c.do_cleanup([])
        self.assertEqual(seen, ["head", "bad", "tail"])
        c.do_cleanup([])
        self.assertEqual(seen, ["head", "bad", "tail"])

    def test_cleanable_raising_head_not_rerun(self):
        seen = []
        c = fr.Cleanable()
        def bad_head(a, b):
            seen.append("head")
            raise RuntimeError("head blew up")
        c.fn = bad_head
        c.chain = [(lambda a, b: seen.append("chain"), "C", "D")]
        with self.assertRaises(RuntimeError):
            c.do_cleanup([])
        c.do_cleanup([])
        self.assertEqual(seen, ["head", "chain"])
        # Control: quiet cleanup runs head then chain once.
        seen.clear()
        c2 = fr.Cleanable()
        c2.fn = lambda a, b: seen.append("head")
        c2.chain = [(lambda a, b: seen.append("chain"), "C", "D")]
        c2.do_cleanup([])
        c2.do_cleanup([])
        self.assertEqual(seen, ["head", "chain"])
        self.assertIsNone(c2.fn)
        self.assertEqual(c2.chain, [])

    def test_release_tree_cycle_refused(self):
        node = {"name": "root", "child": None, "sibling": None}
        node["child"] = node
        with self.assertRaises(ValueError):
            fr.release_tree(node, [])
        a = {"name": "a", "child": None, "sibling": None}
        b = {"name": "b", "child": None, "sibling": a}
        a["child"] = b
        with self.assertRaises(ValueError):
            fr.release_tree(a, [])
        # Control: ordinary tree still releases child, node, sibling.
        trace = []
        tree = {"name": "root",
                "child": {"name": "kid", "child": None, "sibling": None},
                "sibling": {"name": "next", "child": None, "sibling": None}}
        fr.release_tree(tree, trace)
        self.assertEqual([t[1] for t in trace], ["kid", "root", "next"])


if __name__ == "__main__":
    unittest.main()
