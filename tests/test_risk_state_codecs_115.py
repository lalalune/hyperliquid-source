"""Node #115 state codecs: committed bodies compare, and rebuild when possible."""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-state-codecs"
SHARD = ROOT / "research" / "byte-windows" / "risk-state-codecs.json"


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class RiskStateCodecs115Test(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "records.json").read_text())

    def test_committed_bodies_compare_with_target(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        total = len(self.doc["records"])
        self.assertIn(f"{total}/{total} complete FDEs relocation-qualified", proc.stdout)
        self.assertIn(" 0 unmatched", proc.stdout)

    @unittest.skipUnless(can_rebuild(), "rustc 1.95.0 unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("rebuild identical", proc.stdout)

    def test_shard_windows_are_records(self):
        rows = {r["id"]: (r["start"], r["end"], r["component"]) for r in self.doc["records"]}
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertTrue(windows)
        for window in windows:
            self.assertEqual((window["start"], window["end"], window["component"]), rows[window["id"]])

    def test_names_come_from_strings_the_target_loads(self):
        expecting = [r for r in self.doc["records"] if r["function"] == "Visitor::expecting"]
        self.assertTrue(expecting)
        for record in expecting:
            name = record["role"].split("private quantity ")[1].split(":")[0]
            texts = [x.get("content") or "" for x in record["relocations"]]
            self.assertTrue(any(f" for {name}" in t for t in texts), record["id"])


if __name__ == "__main__":
    unittest.main()
