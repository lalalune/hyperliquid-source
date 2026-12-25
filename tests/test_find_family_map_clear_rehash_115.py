import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import find_family_hosts_115 as hosts  # noqa: E402
import find_family_merge_115 as merge  # noqa: E402

MODULES = (hosts, merge)


class FindFamilyMapClearRehash115(unittest.TestCase):
    def test_clear_destroys_every_node(self):
        for mod in MODULES:
            table = mod.OptionsMap()
            for key in ("one", "two", "three"):
                table.index(key).set("v-" + key)
            nodes = list(table._nodes())
            self.assertEqual(len(nodes), 3)
            table.clear()
            # _nodes() advances through node.next; clearing next
            # inside the walk used to stop after the first node.
            for node in nodes:
                self.assertIsNone(node.key)
                self.assertIsNone(node.value)
                self.assertIsNone(node.next)
            self.assertEqual(table.element_count, 0)
            self.assertIsNone(table.first)
            self.assertIsNone(table.find("one"))
            # Control: the cleared map is reusable.
            table.index("one").set("1")
            self.assertEqual(table.find("one"), "1")

    def test_rehash_growth_factor_two(self):
        for mod in MODULES:
            table = mod.OptionsMap()
            table.index("a").set("1")
            self.assertEqual(table.bucket_count, 1)
            table.index("b").set("2")
            self.assertEqual(table.bucket_count, 2)
            # _Prime_rehash_policy: growth max(3, 2 * 2) = 4,
            # smallest prime >= 4 is 5 (not 3).
            table.index("c").set("3")
            self.assertEqual(table.bucket_count, 5)
            for key in ("d", "e"):
                table.index(key).set(key)
            self.assertEqual(table.bucket_count, 5)
            table.index("f").set("6")
            self.assertEqual(table.bucket_count, 11)
            for key in "abcdef":
                self.assertIsNotNone(table.find(key))
            # The walker's name set shares the policy.
            local = mod.NameSet(1)
            for key in ("a", "b", "c"):
                h = mod.hash_bytes(key)
                mod.map_insert(local, h % local.bucket_count, h,
                               mod.NameSetNode(key))
            self.assertEqual(local.bucket_count, 5)
            for key in ("a", "b", "c"):
                self.assertIsNotNone(local.find_name(key))

    def test_erase_node_foreign_refused(self):
        for mod in MODULES:
            table = mod.OptionsMap()
            table.index("a").set("1")
            table.index("b").set("2")
            before = table.items()
            foreign = mod.MapNode("x", "9")
            with self.assertRaises(ValueError):
                table.erase_node(foreign)
            with self.assertRaises(ValueError):
                table.erase_node(None)
            # Nothing mutated: no truncation, no count change.
            self.assertEqual(table.items(), before)
            self.assertEqual(table.element_count, 2)
            # Control: erasing a real node still works.
            node = mod.map_find_name(table, "a")
            table.erase_node(node)
            self.assertEqual(table.element_count, 1)
            self.assertIsNone(table.find("a"))
            self.assertEqual(table.find("b"), "2")

    def test_name_set_bucket_derived_from_hash(self):
        for mod in MODULES:
            local = mod.NameSet(64)
            keys = ["key-%02d" % i for i in range(25)]
            for key in keys:
                h = mod.hash_bytes(key)
                # Deliberately stale bucket: the node must still
                # land in the chain find_name walks (>20 elements
                # takes the hash-bucket path).
                stale = (h % local.bucket_count + 1) % local.bucket_count
                mod.map_insert(local, stale, h, mod.NameSetNode(key))
            self.assertEqual(local.element_count, 25)
            for key in keys:
                self.assertIsNotNone(local.find_name(key), key)
            self.assertIsNone(local.find_name("absent"))
            for bad_h in (-1, True, 1 << 64, "x"):
                with self.assertRaises(ValueError):
                    mod.map_insert(local, 0, bad_h,
                                   mod.NameSetNode("bad"))

    def test_bucket_count_validated(self):
        for mod in MODULES:
            for bad in (0, -1, True, 1.5, "4", None):
                with self.assertRaises(ValueError):
                    mod.OptionsMap(bad)
                with self.assertRaises(ValueError):
                    mod.NameSet(bad)
            if hasattr(mod, "EnumMap"):
                with self.assertRaises(ValueError):
                    mod.EnumMap(0)
            # Controls.
            self.assertEqual(mod.OptionsMap(1).bucket_count, 1)
            self.assertEqual(mod.NameSet(16).bucket_count, 16)


if __name__ == "__main__":
    unittest.main()
