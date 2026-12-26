"""Recorded comparison for node 115's token row iterator step 0x229b520 and the three functions that fix its set key size."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from info_api_query_windows import query_window  # noqa: E402

PACKET = ROOT / "research/work-items/RE-015-i3921-token-rows-next-229b520-115"


class TokenRowsNextTest(unittest.TestCase):
    def test_recorded_bodies_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("0x229b520 565 bytes 500 raw equal 17 fields 64 lsda", run.stdout)
        self.assertIn("0x245c110 773 bytes 675 raw equal 25 fields 76 lsda", run.stdout)
        self.assertIn("0x24722c0 730 bytes 706 raw equal 6 fields 16 lsda", run.stdout)
        self.assertIn("0x2310630 105 bytes 80 raw equal 7 fields 28 lsda", run.stdout)
        self.assertIn("verified 4 functions 2173 bytes", run.stdout)
        self.assertIn("controls rejected: 28 not applicable: 8", run.stdout)

    def test_only_the_open_function_is_registered(self):
        shard = json.loads((ROOT / "research/byte-windows/re-015-i3921-token-rows-next-229b520-115.json").read_text())
        self.assertEqual([(w["start"], w["end"]) for w in shard["windows"]], [(0x229B520, 0x229B755)])
        query_window(PACKET, 0x229B520, 0x229B755)

    def test_set_callees_resolve_to_the_recorded_bodies(self):
        records = json.loads((PACKET / "records.json").read_text())
        basis = {r["target"]: r["basis"] for r in records["referents"]}
        for callee in ("0x245c110", "0x24722c0", "0x1680c10", "0x141e264"):
            self.assertEqual(basis[callee], "equal body", callee)

    def test_recorded_twenty_byte_key_control(self):
        # control.py rebuilds this with cargo; here only the recorded result is read.
        control = json.loads((PACKET / "key20-control.json").read_text())
        self.assertEqual([(r["address"], r["node_bytes"], r["built_bytes"], r["equal_outside_fields"]) for r in control["rows"]],
                         [("0x229b520", 565, 565, True), ("0x245c110", 773, 968, False), ("0x24722c0", 730, 845, False)])


if __name__ == "__main__":
    unittest.main()
