#!/usr/bin/env python3
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "registry_find_sibling_115", os.path.join(ROOT, "tools", "registry_find_sibling_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


class ClearTest(unittest.TestCase):
    def test_clear_destroys_every_node(self):
        om = mod.OptionsMap()
        for k in ("a", "b", "c"):
            om.index(k).set(k.upper())
        nodes = list(om._nodes())
        om.clear()
        self.assertEqual(len(om), 0)
        for node in nodes:
            self.assertIsNone(node.key)
            self.assertIsNone(node.value)
            self.assertIsNone(node.next)


class EntryReleaseTest(unittest.TestCase):
    def _run(self, slot):
        ctrl = mod.SharedControl()
        value = mod.Value(shared=ctrl)
        node = mod.ConfigNode(slot_0x50=slot)
        return ctrl, mod.entry(mod.Status.ok(), value, node,
                               mod.Desc(), "a", "a", "", None)

    def test_normal_exit_releases_copy(self):
        ctrl, _ = self._run(lambda *a: mod.Status.ok())
        self.assertEqual(ctrl.use_count, 1)

    def test_throwing_slot_still_releases_copy(self):
        ctrl = mod.SharedControl()
        value = mod.Value(shared=ctrl)
        def boom(*a):
            raise RuntimeError("slot failed")
        node = mod.ConfigNode(slot_0x50=boom)
        with self.assertRaises(RuntimeError):
            mod.entry(mod.Status.ok(), value, node, mod.Desc(),
                      "a", "a", "", None)
        self.assertEqual(ctrl.use_count, 1)


class KindWidthTest(unittest.TestCase):
    def test_plain_kind_dotted_lookup(self):
        tbl = mod.NameTable([mod.TableNode("foo", kind=0x13)])
        out = [""]
        self.assertIsNotNone(mod.name_lookup("foo.bar", tbl, out))
        self.assertEqual(out, ["bar"])

    def test_wide_kind_read_as_u32(self):
        tbl = mod.NameTable(
            [mod.TableNode("foo", kind=0x100000013)])
        out = [""]
        self.assertIsNotNone(mod.name_lookup("foo.bar", tbl, out))
        self.assertEqual(out, ["bar"])


if __name__ == "__main__":
    unittest.main()
