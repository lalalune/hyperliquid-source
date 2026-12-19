"""Fees data objects: Debug vtables of OrderBuilderInfo / SubBuilder (issue 3913)."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-004-node115-fees-data-objects/builders"


def load_check():
    spec = importlib.util.spec_from_file_location("fees_builder_vtables", HERE / "check.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FeesBuilderVtablesTest(unittest.TestCase):
    def test_replay(self):
        proc = subprocess.run([sys.executable, "-B", str(HERE / "check.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("equal with Addr in its own crate: 4", proc.stdout)

    def test_changed_results_are_rejected(self):
        check = load_check()
        good = json.loads((HERE / "results.json").read_text())
        node = check.base.Node(check.base.NODE)
        windows = check.base.registered()
        check.validate(good, node, windows)
        for tag, addr, verdict in (("split", "0x6452bc8", "callee"), ("split", "0x64503a0", "callee"),
                                   ("single", "0x64503a0", "equal")):
            bad = copy.deepcopy(good)
            bad[tag]["objects"][addr]["verdict"] = verdict
            with self.assertRaises(AssertionError):
                check.validate(bad, node, windows)
        bad = copy.deepcopy(good)
        bad["split"]["functions"]["0x22f4a30"] = {"verdict": "callee"}
        with self.assertRaises(AssertionError):
            check.validate(bad, node, windows)


if __name__ == "__main__":
    unittest.main()
