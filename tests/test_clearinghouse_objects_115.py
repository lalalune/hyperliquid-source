# SPDX-License-Identifier: MIT
"""Node #115 clearinghouse compiler and two-level margin ownership checks."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-001-i11362-clearinghouse-objects"


class ClearinghouseObjects(unittest.TestCase):
    def test_manifest(self):
        files = {
            "README.md", "build.py", "sections.py", "verify_graph.py", "margin_replay.py",
            "consumers.rs", "native.rs", "tiers.rs", "inputs.sha256", "objects.bin", "objects.json",
            "comparison.json", "controls.json", "offline.log",
            "../../../tests/test_clearinghouse_objects_115.py",
        }
        manifest = "".join(
            hashlib.sha256((HERE / name).read_bytes()).hexdigest() + "  " + name + "\n"
            for name in sorted(files)
        )
        self.assertEqual((HERE / "MANIFEST.sha256").read_bytes(), manifest.encode())
        pins = (HERE / "inputs.sha256").read_text().splitlines()
        self.assertEqual(len(set(pins)), 16)
        for line in pins:
            expected, name = line.split("  ")
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), expected)

    def test_controls(self):
        records = json.loads((HERE / "objects.json").read_bytes())
        report = json.loads((HERE / "comparison.json").read_bytes())
        controls = json.loads((HERE / "controls.json").read_bytes())
        self.assertEqual(set(controls), {"table", "median", "iterators"})
        for trial in controls.values():
            self.assertEqual(trial["parent"], records[0]["sha256"])
            self.assertEqual(trial["changed"], [x[0] for x in trial["different"]])
            for i, size, digest in trial["different"]:
                index = report["direct_calls"][i][2]
                self.assertNotEqual(digest, records[index]["sha256"])
        self.assertEqual(controls["table"]["changed"], [1, 2, 54, 82])
        self.assertEqual(controls["table"]["different"][0][1], 2090)
        self.assertEqual(controls["median"]["changed"], [9])
        self.assertEqual(controls["median"]["different"][0][1], 1708)
        self.assertEqual(len(controls["iterators"]["changed"]), 15)

    def test_complete_graph(self):
        log = subprocess.check_output([sys.executable, "-B", HERE / "verify_graph.py"], cwd=ROOT, text=True)
        self.assertIn("parent 9996 vs 10271, unmatched", log)
        self.assertIn("103 matched, 25 extent, 18 fixed byte and 2 frame disagreements", log)
        self.assertIn("45981/45981 fixed equal", log)

    def test_nested_copy(self):
        # This imports the whole-state interpreter, which changes the decoder.
        log = subprocess.check_output([sys.executable, "-B", HERE / "margin_replay.py"], cwd=ROOT, text=True)
        self.assertEqual(log.count("130 tables, 392 tiers, 262 live successors, 287 table allocations"), 2)
        self.assertIn("source guard, sibling alias, incorrect successor and deduction controls passed", log)
        self.assertIn("logical data 13291 63f0bff0c443d81d", log)


if __name__ == "__main__":
    unittest.main()
