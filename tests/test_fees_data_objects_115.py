"""Fees data objects: Debug vtables of ValidateCrossSupportAddArgs (issue 3913)."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-004-node115-fees-data-objects"


def load_check():
    spec = importlib.util.spec_from_file_location("fees_data_objects", HERE / "check.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FeesDataObjectsTest(unittest.TestCase):
    def test_replay(self):
        proc = subprocess.run([sys.executable, "-B", str(HERE / "check.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("newly equal fees-only vtables: 4", proc.stdout)

    def test_changed_results_are_rejected(self):
        check = load_check()
        good = json.loads((HERE / "results.json").read_text())
        node = check.Node(check.NODE)
        windows = check.registered()
        check.validate(good, node, windows)
        for key, addr, verdict in (("corrected", "0x64690b0", "callee"), ("corrected", "0x6468e00", "callee"),
                                   ("original", "0x646a1c0", "equal")):
            bad = copy.deepcopy(good)
            bad[key]["objects"][addr]["verdict"] = verdict
            with self.assertRaises(AssertionError):
                check.validate(bad, node, windows)
        bad = copy.deepcopy(good)
        bad["corrected"]["function_0x36ccc20"]["raw_equal_bytes"] = 590
        with self.assertRaises(AssertionError):
            check.validate(bad, node, windows)


if __name__ == "__main__":
    unittest.main()
