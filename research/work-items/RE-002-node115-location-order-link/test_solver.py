"""Check the address-order inference against exhaustive small partitions."""
from itertools import combinations, product
from pathlib import Path
import runpy
import unittest

fit = runpy.run_path(str(Path(__file__).with_name("rebuild.py")))["fit"]


class TestPartition(unittest.TestCase):
    def test_all_anchor_masks(self):
        # Each complete partition defines a possible world. Hide every subset of its ranks.
        for sites in ((2, 3, 4, 5, 6, 7), (2, 4, 9, 10, 12, 21)):
            for n in (2, 3, 4):
                worlds = []
                for cuts in combinations(range(1, len(sites)), n - 1):
                    ranks = tuple(sum(c <= i for c in cuts) for i in range(len(sites)))
                    span = sum(right - left for i, (left, right) in
                               enumerate(zip(sites, sites[1:]), 1) if i not in cuts)
                    worlds.append((span, ranks))
                observations = {tuple(r if show else None for r, show in zip(ranks, mask))
                                for _, ranks in worlds for mask in product((False, True), repeat=len(sites))}
                for known in observations:
                    allowed = [(s, ranks) for s, ranks in worlds if
                               all(k == r or k is None for k, r in zip(known, ranks))]
                    for weighted in (True, False):
                        best = min(s for s, _ in allowed) if weighted else 0
                        answers = {v: sorted({ranks[i] for s, ranks in allowed if s == best or not weighted})
                                   for i, v in enumerate(sites) if known[i] is None}
                        self.assertEqual(fit(list(zip(sites, known)), n, weighted), (best, answers))

    def test_disordered_anchors(self):
        with self.assertRaises(ValueError):
            fit([(1, 0), (3, 1), (4, 0), (9, 1)], 2)


if __name__ == "__main__":
    unittest.main()
