"""The host 0x605feb0 walks a converted bucket through its sub-index.

research/work-items/RE-001-chain-histogram-snapshot-115/
host-605feb0.objdump.txt:

    60600e9: mov (%rax),%rcx
    60600ec: cmp %rcx,%rax
    60600ef: je 6060130
    6060133: mov 0x28(%rax),%rax     (index at +0x10, array A at +0x18)
    6060137: mov 0x8(%rax),%rax      (first level-0 node)
    606015a: call 605f340
    606015f: mov 0x8(%r15),%rax      (next level-0 node)

The insert host 0x605f700 makes such heads: it stores the block's own
address at +0x00 (0x605fb9a) and builds the index at +0x10 (0x605fbab).
Following +0x00 from such a head would never end.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from chain_histogram_snapshot_115 import (  # noqa: E402
    ChainNode,
    HashLinkListRep,
    Index38,
    IndexBucket,
    ThreadSeed,
    rebuild_and_report,
)


def compare(a, b):
    return (a > b) - (a < b)


def index_bucket(*keys):
    index = Index38(0xC, 0x4, object(), object(), ThreadSeed(bytes(8)))
    for key in keys:
        index.insert(key, compare)
    return IndexBucket(index)


def run(*buckets):
    rep = HashLinkListRep(list(buckets), object(), None, 1, lambda: 0x2000)
    iterator, hist, _ = rebuild_and_report(
        rep, object(), ThreadSeed(bytes(8)), compare)
    return iterator["index"].chains[0], hist


class IndexBucketWalk(unittest.TestCase):
    def test_head_is_linked_to_itself(self):
        bucket = index_bucket(1)
        self.assertIs(bucket.next, bucket)

    def test_every_sub_index_key_is_inserted_and_counted(self):
        keys, hist = run(index_bucket(30, 10, 20, 40))
        self.assertEqual(keys, [10, 20, 30, 40])
        self.assertEqual((hist.count, hist.max, hist.sum), (1, 4, 4))

    def test_empty_sub_index_counts_zero(self):
        # 0x606013e/0x6060141: a null first node goes to 0x605ffa4.
        keys, hist = run(index_bucket())
        self.assertEqual(keys, [])
        self.assertEqual((hist.count, hist.max), (1, 0))

    def test_mixed_bucket_shapes(self):
        keys, hist = run(ChainNode(7), None, index_bucket(9, 3, 5))
        self.assertEqual(keys, [3, 5, 7, 9])
        self.assertEqual((hist.count, hist.max, hist.sum), (3, 3, 4))


if __name__ == "__main__":
    unittest.main()
