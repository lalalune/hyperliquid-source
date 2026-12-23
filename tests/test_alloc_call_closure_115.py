import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alloc-call-closure"
TAB = chr(9)


class AllocCallClosure(unittest.TestCase):
    def test_fresh_decode_equals_committed_output(self):
        out = subprocess.run([sys.executable, str(PACKET / "closure.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("closure.py: OK", out.stdout)

    def test_summary_numbers(self):
        s = json.loads((PACKET / "summary.json").read_text())
        self.assertEqual(s["windows"], 10696)
        self.assertEqual(s["targets"], 8417)
        kinds = s["targets_by_kind"]
        self.assertEqual((kinds["plt"], kinds["registered-start"], kinds["unregistered-fde"]), (1, 8071, 345))
        self.assertEqual(len(kinds), 3)
        self.assertEqual(s["unregistered_fde_bytes"], 417898)
        self.assertEqual(s["unregistered_by_owner"]["sysroot:alloc"], dict(functions=187, bytes=263549))

    def test_log_holds_the_cross_check(self):
        log = (PACKET / "offline.log").read_text()
        for line in ("2309b80 callers 12 sites 26", "3d8e910 callers 11 sites 26", "29f5860 callers 4 sites 8"):
            self.assertIn(line, log)
        rows = (PACKET / "callees.tsv").read_text().splitlines()
        self.assertIn(TAB.join(["0x3d8e910", "unregistered-fde", "unknown", "4365", "11", "26", "none"]), rows)
        self.assertIn(TAB.join(["0x29f5860", "unregistered-fde", "sysroot:alloc", "1222", "4", "8", "callers-dependency"]), rows)


    def test_data_references(self):
        out = subprocess.run([sys.executable, str(PACKET / "data.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("node.rs 1537 13", out.stdout)
        s = json.loads((PACKET / "data-summary.json").read_text())
        got = (s["referenced_addresses"], s["addresses_outside_any_object"], s["objects"], s["object_bytes"], s["equal_bytes"])
        self.assertEqual(got, (931, 0, 931, 27566, 10155))
        self.assertEqual((s["exclusive_objects"], s["exclusive_bytes"], s["exclusive_equal_bytes"]), (408, 11583, 3872))
        self.assertIn("objdump alloc users 34", (PACKET / "offline.log").read_text())


    def test_got_targets(self):
        out = subprocess.run([sys.executable, str(PACKET / "got.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        s = json.loads((PACKET / "got-summary.json").read_text())
        self.assertEqual(s["internal_targets"], 887)
        self.assertEqual(s["targets_by_kind"], dict([("registered-start", 879), ("unregistered-fde", 8)]))
        self.assertEqual(s["unregistered_bytes"], 10384)

    def test_unwind_status(self):
        out = subprocess.run([sys.executable, str(PACKET / "unwind.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        s = json.loads((PACKET / "unwind-summary.json").read_text())
        self.assertEqual(s["windows"], 10696)
        self.assertEqual(s["by_status"]["equal"], dict(windows=8570, bytes=5278085))
        self.assertEqual(s["by_status"]["call-site-ranges"]["windows"], 1)

    def test_vtable_slots(self):
        out = subprocess.run([sys.executable, str(PACKET / "vtables.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        s = json.loads((PACKET / "vtable-summary.json").read_text())
        self.assertEqual(s["slots"], 236)
        self.assertEqual(s["alloc_functions_named"], 190)
        self.assertEqual(s["objects"], 189)
        self.assertEqual(s["slots_outside_any_object"], 0)


if __name__ == "__main__":
    unittest.main()
