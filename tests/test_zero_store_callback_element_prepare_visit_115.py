#!/usr/bin/env python3
"""Callback must not undo the routine's own zero store (#115).

element_prepare zeroes each element (zeroed_0xa88) before prepare,
and element_visit_reset stores 0 at obj+0x00 before visiting. Both
already refused a respelled store key after the callback, but a
callback deleting/overwriting the stored value itself was accepted
and success was reported with the element/field unzeroed.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


EP = _load("element_prepare_115")
EV = _load("element_visit_reset_115")


class ZeroStoreCallbackTest(unittest.TestCase):
    def test_prepare_deleting_or_falsifying_zero_mark_refuses(self):
        for tamper in ("del", False, 1):
            holder = {"counter": 0}
            element = {}
            collection = {"field_0x00": 1, "first": [element], "second": []}

            def prepare(el, tamper=tamper):
                if tamper == "del":
                    del el["zeroed_0xa88"]
                else:
                    el["zeroed_0xa88"] = tamper

            with self.assertRaises(ValueError):
                EP.element_prepare(holder, collection, prepare)
            # Refused before counting/ready, guard still released.
            self.assertEqual(holder, {"counter": 0})

    def test_visit_overwriting_field0_refuses_before_more_visits(self):
        for value in (999, False):
            obj = {0x00: 7, 0x08: 0x1000, 0x10: 0x1000 + 2 * 0x180}
            seen = []

            def visit(ptr, value=value):
                seen.append(ptr)
                obj[0x00] = value

            with self.assertRaises(ValueError):
                EV.element_visit_reset(obj, visit)
            self.assertEqual(seen, [0x1000])
            self.assertEqual(obj[0x10], 0x1000 + 2 * 0x180)  # not reset

    def test_untampered_controls_still_succeed(self):
        holder = {"counter": 0}
        element = {}
        log = EP.element_prepare(
            holder, {"field_0x00": 1, "first": [element], "second": []},
            lambda el: None)
        self.assertEqual(log, [("acquire", 9), ("release",)])
        self.assertIs(element["zeroed_0xa88"], True)
        self.assertEqual(holder, {"counter": 1, "ready": 1})
        obj = {0x00: 7, 0x08: 0x1000, 0x10: 0x1180}
        self.assertEqual(EV.element_visit_reset(obj, lambda p: None), [0x1000])
        self.assertEqual(obj, {0x00: 0, 0x08: 0x1000, 0x10: 0x1000})


if __name__ == "__main__":
    unittest.main()
