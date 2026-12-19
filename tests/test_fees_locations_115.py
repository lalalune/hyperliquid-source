"""Fees data objects: panic Location l1/src/fees/fees.rs:259:57 (issue 3913)."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-004-node115-fees-data-objects/locations"


def load_check():
    spec = importlib.util.spec_from_file_location("fees_locations", HERE / "check.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FeesLocationsTest(unittest.TestCase):
    def test_replay(self):
        proc = subprocess.run([sys.executable, "-B", str(HERE / "check.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("equal at column 57", proc.stdout)
        self.assertIn("3 more Locations equal", proc.stdout)
        self.assertIn("2 more Locations equal", proc.stdout)

    def test_changed_results_are_rejected(self):
        check = load_check()
        good = json.loads((HERE / "results.json").read_text())
        node = check.base.Node(check.base.NODE)
        check.validate(good, node)
        for tag, verdict in (("exact", "callee"), ("shifted", "equal")):
            bad = copy.deepcopy(good)
            bad[tag]["objects"]["0x6468b98"]["verdict"] = verdict
            with self.assertRaises(AssertionError):
                check.validate(bad, node)
        check.validate_cap(good, node)
        check.validate_slice(good, node)
        bad = copy.deepcopy(good)
        bad["slice-merged"]["functions"]["0x543dc50"]["verdict"] = "callee"
        with self.assertRaises(AssertionError):
            check.validate_slice(bad, node)
        for tag, addr, verdict in (("cap", "0x6483fe0", "different"), ("cap-original", "0x6493948", "equal")):
            bad = copy.deepcopy(good)
            bad[tag]["objects"][addr]["verdict"] = verdict
            with self.assertRaises(AssertionError):
                check.validate_cap(bad, node)
        bad = copy.deepcopy(good)
        bad["shifted"]["column"] = 57
        with self.assertRaises(AssertionError):
            check.validate(bad, node)


if __name__ == "__main__":
    unittest.main()
