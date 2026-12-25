"""Callback-state safety for element prepare + element visit/reset (#115)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import element_prepare_115 as ep
import element_visit_reset_115 as ev


def coll(elements):
    return {"field_0x00": len(elements), "first": elements, "second": []}


class TestElementPrepareCallbackState(unittest.TestCase):
    def test_prepare_deleting_or_flipping_zero_mark_refused(self):
        for undo in (lambda e: e.pop("zeroed_0xa88"),
                     lambda e: e.update(zeroed_0xa88=False),
                     lambda e: e.update(zeroed_0xa88=1)):
            holder = {"counter": 0, "ready": 0}
            element = {"name": "a"}
            with self.assertRaises(ValueError):
                ep.element_prepare(holder, coll([element]), undo)
            # Refusal lands before the counter increment and ready.
            self.assertEqual(holder, {"counter": 0, "ready": 0})

    def test_prepare_deleting_counter_refused_cleanly(self):
        holder = {"counter": 0, "ready": 0}

        def prepare(element):
            holder.pop("counter")

        with self.assertRaises(ValueError):
            ep.element_prepare(holder, coll([{"name": "a"}]), prepare)
        self.assertEqual(holder, {"ready": 0})

    def test_same_element_twice_refused_before_prepare(self):
        element = {"name": "a"}
        calls = []
        holder = {"counter": 0, "ready": 0}
        with self.assertRaises(ValueError):
            ep.element_prepare(holder, coll([element, element]),
                               lambda e: calls.append(e["name"]))
        self.assertEqual(calls, [])
        self.assertNotIn("zeroed_0xa88", element)
        self.assertEqual(holder, {"counter": 0, "ready": 0})

    def test_swapped_in_prepared_element_not_reprepared(self):
        first, second = {"name": "a"}, {"name": "b"}
        collection = coll([first, second])
        calls = []

        def prepare(element):
            calls.append(element["name"])
            collection["first"] = [first, first]

        holder = {"counter": 0, "ready": 0}
        with self.assertRaises(ValueError):
            ep.element_prepare(holder, collection, prepare)
        self.assertEqual(calls, ["a"])
        self.assertEqual(holder, {"counter": 1, "ready": 0})

    def test_quiet_prepare_control(self):
        elements = [{"name": "a"}, {"name": "b"}]
        holder = {"counter": 0, "ready": 0}
        log = ep.element_prepare(holder, coll(elements), lambda e: None)
        self.assertEqual(holder, {"counter": 2, "ready": 1})
        self.assertTrue(all(e["zeroed_0xa88"] is True for e in elements))
        self.assertEqual(log, [("acquire", 9), ("release",)])


class TestElementVisitCallbackState(unittest.TestCase):
    def test_visit_rewriting_field0_or_begin_refused(self):
        for corrupt in (lambda obj: obj.update({0x00: 9}),
                        lambda obj: obj.update({0x00: True}),
                        lambda obj: obj.update({0x08: 0x2000})):
            obj = {0x00: 7, 0x08: 0x1000, 0x10: 0x1180}
            with self.assertRaises(ValueError):
                ev.element_visit_reset(obj, lambda p: corrupt(obj))
            # The end reset never ran on the refused walk.
            self.assertEqual(obj[0x10], 0x1180)

    def test_corrupting_first_visit_stops_remaining_visits(self):
        obj = {0x00: 7, 0x08: 0x1000, 0x10: 0x1480}
        seen = []

        def visit(pointer):
            seen.append(pointer)
            obj[0x00] = 9

        with self.assertRaises(ValueError):
            ev.element_visit_reset(obj, visit)
        self.assertEqual(seen, [0x1000])

    def test_quiet_visit_control(self):
        obj = {0x00: 7, 0x08: 0x1000, 0x10: 0x1300}
        seen = []
        visited = ev.element_visit_reset(obj, seen.append)
        self.assertEqual(visited, [0x1000, 0x1180])
        self.assertEqual(seen, visited)
        self.assertEqual(obj, {0x00: 0, 0x08: 0x1000, 0x10: 0x1000})


if __name__ == "__main__":
    unittest.main()
