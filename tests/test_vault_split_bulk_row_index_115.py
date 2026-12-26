import collections
import pathlib
import sys
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vault_split_body115 as vs  # noqa: E402


class BulkRowIndexTest(unittest.TestCase):
    def test_bulk_sample_rows_are_offset_past_named_cases(self):
        def fake_check(harness, cases, variants=(), keep=0, hits=None):
            cases = list(cases)
            stats = {"cases": len(cases), "mismatches": 0,
                     "first_mismatch": None, "kinds": collections.Counter(),
                     "stores": collections.Counter()}
            caught = {name: [0, None] for name in variants}
            rows = [(i, "case%d" % i) for i in range(0, len(cases), keep)] if keep else []
            return stats, caught, rows

        harness = types.SimpleNamespace(
            machine=types.SimpleNamespace(branches={}, counts={}))
        with mock.patch.object(vs.F, "load_image", return_value=object()), \
                mock.patch.object(vs, "locations",
                                  return_value={va: 0 for va in vs.EVENT_SITES.values()}), \
                mock.patch.object(vs, "Harness", return_value=harness), \
                mock.patch.object(vs, "named_cases", return_value=[object(), object()]), \
                mock.patch.object(vs, "random_cases",
                                  side_effect=lambda count, seed=0: iter([object()] * count)), \
                mock.patch.object(vs, "check_stream", side_effect=fake_check), \
                mock.patch.object(vs, "mutants_of", return_value=[]), \
                mock.patch.object(vs, "run_mutants", return_value=[]), \
                mock.patch.object(vs, "structural_controls", return_value=[]):
            result = vs.analyse(count=12, mutant_cases=3)
        # Named rows keep=1 -> 0,1; bulk rows keep=6 -> bulk 0,6, which are
        # merged-stream cases 2 and 8, not a second pair of 0 and 6.
        self.assertEqual([row[0] for row in result["rows"]], [0, 1, 2, 8])


if __name__ == "__main__":
    unittest.main()
