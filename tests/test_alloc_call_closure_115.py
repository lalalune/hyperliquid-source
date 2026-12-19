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
        self.assertEqual(s["windows"], 9644)
        self.assertEqual(s["targets"], 7578)
        kinds = s["targets_by_kind"]
        self.assertEqual((kinds["plt"], kinds["registered-start"], kinds["unregistered-fde"]), (1, 6955, 622))
        self.assertEqual(len(kinds), 3)
        self.assertEqual(s["unregistered_fde_bytes"], 580017)
        self.assertEqual(s["unregistered_by_owner"]["sysroot:alloc"], dict(functions=326, bytes=407698))

    def test_log_holds_the_cross_check(self):
        log = (PACKET / "offline.log").read_text()
        for line in ("2309b80 callers 8 sites 18", "23001a0 callers 8 sites 18", "29f5860 callers 4 sites 8"):
            self.assertIn(line, log)
        rows = (PACKET / "callees.tsv").read_text().splitlines()
        self.assertIn(TAB.join(["0x23001a0", "unregistered-fde", "sysroot:std", "330", "8", "18", "library-location"]), rows)
        self.assertIn(TAB.join(["0x29f5860", "unregistered-fde", "sysroot:alloc", "1222", "4", "8", "callers-dependency"]), rows)


    def test_data_references(self):
        out = subprocess.run([sys.executable, str(PACKET / "data.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("node.rs 1537 13", out.stdout)
        s = json.loads((PACKET / "data-summary.json").read_text())
        got = (s["referenced_addresses"], s["addresses_outside_any_object"], s["objects"], s["object_bytes"], s["equal_bytes"])
        self.assertEqual(got, (727, 0, 727, 21522, 8677))
        self.assertEqual((s["exclusive_objects"], s["exclusive_bytes"], s["exclusive_equal_bytes"]), (408, 11583, 3872))
        self.assertIn("objdump alloc users 34", (PACKET / "offline.log").read_text())


    def test_got_targets(self):
        out = subprocess.run([sys.executable, str(PACKET / "got.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        s = json.loads((PACKET / "got-summary.json").read_text())
        self.assertEqual(s["internal_targets"], 812)
        self.assertEqual(s["targets_by_kind"], dict([("registered-start", 802), ("unregistered-fde", 10)]))
        self.assertEqual(s["unregistered_bytes"], 9406)

    def test_unwind_status(self):
        out = subprocess.run([sys.executable, str(PACKET / "unwind.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        s = json.loads((PACKET / "unwind-summary.json").read_text())
        self.assertEqual(s["windows"], 10372)
        self.assertEqual(s["by_status"]["equal"], dict(windows=8510, bytes=5256981))
        self.assertEqual(s["by_status"]["call-site-ranges"]["windows"], 1)

    def test_vtable_slots(self):
        out = subprocess.run([sys.executable, str(PACKET / "vtables.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        s = json.loads((PACKET / "vtable-summary.json").read_text())
        self.assertEqual(s["slots"], 213)
        self.assertEqual(s["alloc_functions_named"], 176)
        self.assertEqual(s["objects"], 170)
        self.assertEqual(s["slots_outside_any_object"], 0)


if __name__ == "__main__":
    unittest.main()
