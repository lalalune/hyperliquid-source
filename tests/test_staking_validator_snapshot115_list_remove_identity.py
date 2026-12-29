"""Tests for list-remove-identity in tools/staking_validator_snapshot115.py.

The round-robin spread keeps a list of queues (lists) and drops a
queue once it is exhausted. list.remove(queue) deletes the first
queue that compares EQUAL, so two equal-valued queues can drop the
wrong one and keep the exhausted queue, which is then popped again.
_remove_by_identity deletes the exact object and raises ValueError
when it is absent, like list.remove. Source is checked by text so
module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/staking_validator_snapshot115.py'
SITES = 1

def _remove_by_identity(items, item):
    for index, candidate in enumerate(items):
        if candidate is item:
            del items[index]
            return
    raise ValueError("list-remove-identity: item not in list")

class ListRemoveIdentityTest(unittest.TestCase):
    def test_helper_and_sites_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertIn("def _remove_by_identity(items, item):", src)
        self.assertEqual(src.count("_remove_by_identity("), SITES + 1)
        self.assertNotIn("queues.remove(queue)", src)

    def test_equal_queue_no_longer_dropped_instead(self):
        other, exhausted = [], []
        queues = [other, exhausted]
        # old behaviour: remove([]) drops the first empty queue,
        # which need not be the exhausted object meant
        old = [other, exhausted]
        old.remove(exhausted)
        self.assertIs(old[0], exhausted)
        _remove_by_identity(queues, exhausted)
        self.assertEqual(len(queues), 1)
        self.assertIs(queues[0], other)

    def test_positive_controls(self):
        a, b, c = [1], [2], [3]
        queues = [a, b, c]
        _remove_by_identity(queues, b)
        self.assertEqual(queues, [a, c])
        with self.assertRaises(ValueError):
            _remove_by_identity(queues, [2])

if __name__ == "__main__":
    unittest.main()
