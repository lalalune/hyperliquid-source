#!/usr/bin/env python3
"""paths() must read the record glob callers build with os.path.join.

The lu-miss verifiers pass os.path.join('*', 'records.json'), which is
'*\\records.json' on Windows; paths() matches candidates in their POSIX
'slug/records.json' spelling, so that pattern used to match nothing and
the prior-corpus census silently came back empty.
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_prior_corpus as corpus


class PriorCorpusSeparatorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.found = (
            self.root / "research/work-items/packet-a/records.json",
            self.root / "research/work-items/packet-b/records.json",
        )
        original = corpus._reference
        corpus._reference = lambda root: (self.root, self.found)
        self.addCleanup(setattr, corpus, "_reference", original)

    def test_windows_join_pattern_matches_records(self):
        self.assertEqual(corpus.paths(self.root, "*\\records.json"),
                         sorted(str(p) for p in self.found))

    def test_posix_and_slug_patterns_unchanged(self):
        self.assertEqual(corpus.paths(self.root, "*/records.json"),
                         sorted(str(p) for p in self.found))
        self.assertEqual(corpus.paths(self.root, "*packet-a*/records.json"),
                         [str(self.found[0])])
        self.assertEqual(corpus.paths(self.root, "packet-a"),
                         [str(self.found[0].parent)])
        self.assertEqual(corpus.paths(self.root, "not-a-real-packet"), [])


if __name__ == "__main__":
    unittest.main()
