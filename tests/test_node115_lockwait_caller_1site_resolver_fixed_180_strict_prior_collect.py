"""Tests for strict-prior-collect in tools/node115_lockwait_caller_1site_resolver_fixed_180.py.

The prior-corpus scan swallowed failures at two sites: collecting
a prior records.json that was unreadable or corrupt fell into
``except Exception: pass`` without recording anything in
``pskipped``, so the ``priors 0 skipped`` check still passed and
the disjointness check never saw that prior's ranges; and the
cache fingerprint omitted unreadable candidates entirely, so a
fingerprint computed with a prior missing equalled one computed
without it and a stale cache could be reused. The tool now
records the failure in ``pskipped`` and marks the fingerprint
entry ``UNREADABLE:<type>``. Readable priors collect and
fingerprint exactly as before (positive controls); only
unreadable/corrupt priors change. Source is checked by text so
module-level setup is not executed.
"""
import hashlib
import json
import os
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_fixed_180.py'

def old_collect(cand):
    priors, pskipped = [], []
    for p in cand:
        try:
            with open(p) as f:
                priors.append(json.load(f))
        except Exception:
            pass
    return priors, pskipped

def new_collect(cand):
    priors, pskipped = [], []
    for p in cand:
        try:
            with open(p) as f:
                priors.append(json.load(f))
        except Exception as exc:
            pskipped.append((p, type(exc).__name__))
    return priors, pskipped

def old_fp(cand):
    fp = []
    for p in cand:
        try:
            with open(p, "rb") as f:
                fp.append([os.path.basename(p),
                           hashlib.sha256(f.read()).hexdigest()])
        except Exception:
            pass
    return fp

def new_fp(cand):
    fp = []
    for p in cand:
        try:
            with open(p, "rb") as f:
                fp.append([os.path.basename(p),
                           hashlib.sha256(f.read()).hexdigest()])
        except Exception as exc:
            fp.append([os.path.basename(p),
                       "UNREADABLE:" + type(exc).__name__])
    return fp

class StrictPriorCollectTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.good = os.path.join(self.dir, "good.json")
        with open(self.good, "w") as f:
            f.write('{"start": 1, "end": 2}')
        self.bad = os.path.join(self.dir, "bad.json")
        with open(self.bad, "w") as f:
            f.write("{corrupt")
        self.gone = os.path.join(self.dir, "gone.json")

    def test_both_sites_guarded(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(
            src.count('"UNREADABLE:" + type(exc).__name__'), 1)
        self.assertEqual(
            src.count("pskipped.append((d, type(exc).__name__))"), 1)

    def test_positive_controls_unchanged(self):
        self.assertEqual(old_collect([self.good]),
                         new_collect([self.good]))
        self.assertEqual(old_fp([self.good]), new_fp([self.good]))

    def test_corrupt_prior_no_longer_dropped(self):
        priors, pskipped = old_collect([self.good, self.bad])
        self.assertEqual(pskipped, [])
        priors, pskipped = new_collect([self.good, self.bad])
        self.assertEqual(len(priors), 1)
        self.assertEqual(pskipped,
                         [(self.bad, "JSONDecodeError")])

    def test_missing_prior_changes_fingerprint(self):
        self.assertEqual(old_fp([self.good, self.gone]),
                         old_fp([self.good]))
        self.assertNotEqual(new_fp([self.good, self.gone]),
                            new_fp([self.good]))

if __name__ == "__main__":
    unittest.main()
