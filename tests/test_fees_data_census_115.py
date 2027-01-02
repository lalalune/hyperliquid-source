"""Fees data census: fees-exclusive data objects against the builds of compared fees windows (issue 3913)."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-004-node115-fees-data-objects/census"


def load_check():
    spec = importlib.util.spec_from_file_location("fees_data_census", HERE / "check.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FeesDataCensusTest(unittest.TestCase):
    def test_replay(self):
        proc = subprocess.run([sys.executable, "-B", str(HERE / "check.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("83 of 87 fees-exclusive objects equal a build, 1715 of 1825 bytes", proc.stdout)

    def test_changed_results_are_rejected(self):
        check = load_check()
        good = json.loads((HERE / "results.json").read_text(encoding='utf-8'))
        node = check.base.Node(check.base.NODE)
        check.validate(good, node)
        bad = copy.deepcopy(good)
        bad["rows"]["0x64690b0"]["verdict"] = "equal"
        with self.assertRaises(AssertionError):
            check.validate(bad, node)
        bad = copy.deepcopy(good)
        bad["rows"]["0x5f67be"]["text"] = "referral_discounts"
        with self.assertRaises(Exception):
            check.validate(bad, node)
        bad = copy.deepcopy(good)
        bad["rows"]["0x929d7c"]["builds"] = {}
        with self.assertRaises(AssertionError):
            check.validate(bad, node)
        bad = copy.deepcopy(good)
        bad["equal_bytes"] += 1
        with self.assertRaises(AssertionError):
            check.validate(bad, node)


if __name__ == "__main__":
    unittest.main()
