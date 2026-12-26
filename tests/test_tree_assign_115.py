#!/usr/bin/env python3
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "tree_assign_115", os.path.join(ROOT, "tools", "tree_assign_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


class CyclicDstTest(unittest.TestCase):
    def test_normal_assign_unchanged(self):
        dst = mod.Container(root=mod.Node("old"), count=1)
        src = mod.Container(root=mod.Node("new", tag=3), count=1)
        events = []
        mod.assign(dst, src, events)
        self.assertEqual(dst.count, 1)
        self.assertEqual(dst.root.tag, 3)

    def test_cyclic_dst_refused_untouched(self):
        a = mod.Node("a")
        b = mod.Node("b")
        a.child = b
        b.child = a
        dst = mod.Container(root=a, slot20=b, count=2)
        src = mod.Container()
        events = []
        with self.assertRaises(ValueError):
            mod.assign(dst, src, events)
        self.assertIs(dst.root, a)
        self.assertEqual(dst.count, 2)
        self.assertEqual(events, [])


class SsoByteLengthTest(unittest.TestCase):
    def test_ascii_sso_unchanged(self):
        self.assertTrue(mod.Node("n", stra="x" * 15).stra_inline)
        self.assertFalse(mod.Node("n", stra="x" * 16).stra_inline)

    def test_multibyte_string_measured_in_bytes(self):
        # 8 characters, 16 UTF-8 bytes: heap form, not inline.
        node = mod.Node("n", stra="\u00e9" * 8)
        self.assertFalse(node.stra_inline)

    def test_dispose_size_is_byte_length_plus_one(self):
        node = mod.Node("n", stra="\u00e9" * 16)
        events = []
        mod._dispose(node, events)
        self.assertEqual(events, [("dispose", "n", "A", 33)])


if __name__ == "__main__":
    unittest.main()
