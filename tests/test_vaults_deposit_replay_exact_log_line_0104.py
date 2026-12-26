"""Regression: substring-only output line must not pass deposit replay."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vaults_deposit_replay as replay

class _Case:
    def assertIn(self, member, container):
        if member not in container:
            raise AssertionError(f"{member!r} not in {container!r}")
    def assertEqual(self, a, b):
        if a != b:
            raise AssertionError(f"{a!r} != {b!r}")

class ExactLogLineTests(unittest.TestCase):
    def test_substring_line_rejected(self):
        output = replay.OVERLAP + "[]\n" + "deposit 2249\n"
        log = replay.OVERLAP + "[]\n" + "xdeposit 2249x\n"
        with mock.patch.object(replay, "load_registry", side_effect=RuntimeError("registry reached")):
            with self.assertRaises(AssertionError):
                replay.check_deposit_replay(_Case(), output, log)

if __name__ == "__main__":
    unittest.main()
