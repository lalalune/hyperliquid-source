"""Alias-name matching for the FilterPolicy registrations model.

The registration table records pattern parts beside each entry name
('rocksdb.BloomFilter' beside 'bloomfilter', 'rocksdb.RibbonFilter'
beside 'ribbonfilter'); requesting a policy by its alias name must
select the same factory as the entry name, with the same
most-specific option-element rule.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from filter_policy_registrations_115 import create, find_factory


class TestAliasNames(unittest.TestCase):
    def test_bloom_alias(self):
        self.assertEqual(find_factory("rocksdb.BloomFilter:10").index, 2)
        policy = create("rocksdb.BloomFilter:10")
        self.assertEqual(policy.policy_class, "rocksdb::BloomFilterPolicy")
        self.assertEqual(policy.bits, 10.0)

    def test_bloom_alias_most_specific(self):
        self.assertEqual(
            find_factory("rocksdb.BloomFilter:10:false").index, 3)

    def test_ribbon_alias(self):
        self.assertEqual(find_factory("rocksdb.RibbonFilter:10").index, 5)
        self.assertEqual(
            find_factory("rocksdb.RibbonFilter:10:true").index, 4)
        self.assertEqual(
            find_factory("rocksdb.RibbonFilter:10:3").index, 6)
        policy = create("rocksdb.RibbonFilter:10:3")
        self.assertEqual(policy.policy_class, "rocksdb::RibbonFilterPolicy")
        self.assertEqual(policy.int_param, 3)

    def test_entry_names_unchanged(self):
        self.assertEqual(find_factory("bloomfilter:10").index, 2)
        self.assertEqual(find_factory("ribbonfilter:10:true").index, 4)
        self.assertIsNone(find_factory("rocksdb.NoSuchFilter:10"))


if __name__ == "__main__":
    unittest.main()
