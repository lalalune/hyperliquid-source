import importlib.util
import unittest
from pathlib import Path
from unittest import mock

_TOOL = (Path(__file__).resolve().parents[1] / "tools"
         / "xxh3_hashlong_64b115.py")
_spec = importlib.util.spec_from_file_location("xxh3_hashlong_64b115", _TOOL)
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

EXPECTED = {
    "len241_zeros_seed0": 0x5C5B5D5D40C59CE3,
    "len241_a_seed0": 0xF6CFEF5C5ACA1930,
    "len512_pattern_seed0": 0xF58202B8D9019D1D,
    "len1024_seq_seedP1": 0xC09766CEA347AAE6,
    "len241_zeros_seed1": 0x8EF42DD2D1D7A75F,
    "len2048_seq_seed7": 0x607B46EF2832250A,
    "len300_pattern_seedDEAD": 0xB33F489CD50CCE5B,
}


class CheckValueAnchoringTest(unittest.TestCase):
    def test_check_values_match_oracle_values(self):
        # Well-formed control: the unmodified model reproduces the
        # libxxhash-confirmed check values from the module docstring.
        self.assertEqual(tool.check_values(), EXPECTED)

    def test_verify_rejects_shared_constant_drift(self):
        # INIT_ACC is shared by the implementation and the reference,
        # and generate_cases() derives expected values from the
        # implementation itself, so swapping two accumulators makes
        # every case still "agree" while all check values drift.
        # verify() must anchor check_values() to the pinned oracle
        # values and report the drift. Binary grounding is stubbed
        # out: it does not cover INIT_ACC.
        original = list(tool.INIT_ACC)
        tool.INIT_ACC[0], tool.INIT_ACC[7] = original[7], original[0]
        self.addCleanup(tool.INIT_ACC.__setitem__, slice(None), original)
        with mock.patch.object(tool, "_read_binary", return_value=b""), \
                mock.patch.object(tool, "verify_binary", return_value=True):
            self.assertNotEqual(tool.verify(), 0)


if __name__ == "__main__":
    unittest.main()
