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
        s = json.loads((PACKET / "summary.json").read_text(encoding='utf-8'))
        self.assertEqual(s["windows"], 11087)
        self.assertEqual(s["targets"], 8932)
        kinds = s["targets_by_kind"]
        self.assertEqual((kinds["plt"], kinds["registered-start"], kinds["unregistered-fde"]), (1, 8831, 100))
        self.assertEqual(len(kinds), 3)
        self.assertEqual(s["unregistered_fde_bytes"], 167008)
        self.assertEqual(s["unregistered_by_owner"]["sysroot:alloc"], dict(functions=28, bytes=50124))

    def test_log_holds_the_cross_check(self):
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        for line in ("2309b80 callers 14 sites 30", "3d8e910 callers 12 sites 28", "29f5860 callers 4 sites 8"):
            self.assertIn(line, log)
        rows = (PACKET / "callees.tsv").read_text(encoding='utf-8').splitlines()
        self.assertIn(TAB.join(["0x3d8e910", "registered-start", "action-wire", "4365", "12", "28", ""]), rows)
        self.assertIn(TAB.join(["0x29f5860", "unregistered-fde", "sysroot:alloc", "1222", "4", "8", "callers-dependency"]), rows)


    def test_data_references(self):
        out = subprocess.run([sys.executable, str(PACKET / "data.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("node.rs 1537 13", out.stdout)
        s = json.loads((PACKET / "data-summary.json").read_text(encoding='utf-8'))
        got = (s["referenced_addresses"], s["addresses_outside_any_object"], s["objects"], s["object_bytes"], s["equal_bytes"])
        self.assertEqual(got, (948, 0, 948, 27981, 10177))
        self.assertEqual((s["exclusive_objects"], s["exclusive_bytes"], s["exclusive_equal_bytes"]), (408, 11583, 3872))
        self.assertIn("objdump alloc users 34", (PACKET / "offline.log").read_text(encoding='utf-8'))


    def test_got_targets(self):
        out = subprocess.run([sys.executable, str(PACKET / "got.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        s = json.loads((PACKET / "got-summary.json").read_text(encoding='utf-8'))
        self.assertEqual(s["internal_targets"], 905)
        self.assertEqual(s["targets_by_kind"], dict([("registered-start", 900), ("unregistered-fde", 5)]))
        self.assertEqual(s["unregistered_bytes"], 9929)

    def test_unwind_status(self):
        out = subprocess.run([sys.executable, str(PACKET / "unwind.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        s = json.loads((PACKET / "unwind-summary.json").read_text(encoding='utf-8'))
        self.assertEqual(s["windows"], 11087)
        self.assertEqual(s["by_status"]["equal"], dict(windows=8451, bytes=5252221))
        self.assertEqual(s["by_status"]["call-site-ranges"]["windows"], 1)

    def test_vtable_slots(self):
        out = subprocess.run([sys.executable, str(PACKET / "vtables.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        s = json.loads((PACKET / "vtable-summary.json").read_text(encoding='utf-8'))
        self.assertEqual(s["slots"], 227)
        self.assertEqual(s["alloc_functions_named"], 180)
        self.assertEqual(s["objects"], 180)
        self.assertEqual(s["slots_outside_any_object"], 0)


if __name__ == "__main__":
    unittest.main()
