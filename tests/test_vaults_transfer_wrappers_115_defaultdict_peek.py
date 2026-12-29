"""Tests for defaultdict-peek in tools/vaults_transfer_wrappers_115.py.

Read sites here subscript a defaultdict with a key that may be
absent; mapping[key] auto-vivifies and inserts a phantom empty
entry, so later iteration/len/items over the mapping reports a key
that was never recorded. _defaultdict_peek returns the stored value
or a fresh default without mutating the mapping. Source is checked
by text so module-level setup is not run.
"""
import collections
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/vaults_transfer_wrappers_115.py'
SITES = 1

def _defaultdict_peek(mapping, key):
    if key in mapping:
        return mapping[key]
    factory = getattr(mapping, "default_factory", None)
    return factory() if factory is not None else None

class DefaultdictPeekTest(unittest.TestCase):
    def test_helper_and_sites_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertIn("def _defaultdict_peek(mapping, key):", src)
        self.assertEqual(src.count("_defaultdict_peek("), SITES + 1)

    def test_absent_read_no_longer_inserts_phantom(self):
        refs = collections.defaultdict(list)
        refs[1].append(10)
        # old behaviour: reading an absent key inserts it
        old = collections.defaultdict(list)
        self.assertEqual(old[2], [])
        self.assertIn(2, old)
        self.assertEqual(_defaultdict_peek(refs, 2), [])
        self.assertNotIn(2, refs)
        self.assertEqual(len(refs), 1)

    def test_positive_controls(self):
        refs = collections.defaultdict(list)
        refs[1].append(10)
        self.assertEqual(_defaultdict_peek(refs, 1), [10])
        hits = collections.defaultdict(set)
        self.assertEqual(_defaultdict_peek(hits, "x"), set())
        self.assertNotIn("x", hits)

if __name__ == "__main__":
    unittest.main()
