"""Recorded comparison for node 115's MessagePack content reader of the untagged OidOrCloid enum at 0x421af50."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3912-oid-or-cloid-rmp-421af50-115"
SHARD = ROOT / "research/byte-windows/re-008-i3912-oid-or-cloid-rmp-421af50-115.json"


sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows


class OidOrCloidRmpContentReaderTest(unittest.TestCase):
    def test_recorded_body_replays(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("0x421af50..0x421b142 498 B: 450 raw equal, 52 relocation, 446 single-byte changes rejected", run.stdout)
        self.assertIn("PASS 1 windows, 498 B", run.stdout)

    def test_registered_window_is_the_record(self):
        (window,) = json.loads(SHARD.read_text())["windows"]
        (record,) = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual((window["start"], window["end"]), (0x421AF50, 0x421B142))
        self.assertEqual(window["component"], "action-wire")
        rows = ReplacedRows(ROOT, json.loads((ROOT / "research/byte-windows.json").read_bytes()))
        compiled = rows.pinned(window, lambda row: row["source"]["body_sha256"] == record["source_body_sha256"])
        self.assertEqual(compiled["source"]["path"], str((PACKET / "bodies.bin").relative_to(ROOT)))
        self.assertEqual(rows.record(compiled["relocations"]), record["relocations"])
        self.assertEqual(window["target_body_sha256"], record["target_body_sha256"])

    def test_call_fields_literals_and_callee_bodies(self):
        (record,) = json.loads((PACKET / "records.json").read_text())["records"]
        ops = record["operands"]
        literals = {o["target"]: o["literal_bytes"] for o in ops if "literal_bytes" in o}
        self.assertEqual(literals, {"0x7c93bd": 5, "0x7c93c2": 58})
        by_symbol = {}
        for o in ops:
            by_symbol.setdefault(o["probe_symbol"], set()).add(o["target"])
        self.assertTrue(all(len(v) == 1 for v in by_symbol.values()))
        bodies = {o["target"]: o["callee_body"] for o in ops if "callee_body" in o}
        equal = {t for t, b in bodies.items() if b == "equal outside relocation fields"}
        self.assertEqual(equal, {"0x3b2ce60", "0x4233370", "0x4232440", "0x3b2a5f0", "0x30466c0", "0x64df4c0"})
        self.assertTrue(bodies["0x64df4a0"].startswith("differs"))

    def test_control_is_listed_and_logged(self):
        specs = json.loads((PACKET / "specs.json").read_text())
        self.assertEqual(specs["negatives"], [["probe", "--cfg no_device"]])
        log = (PACKET / "offline.log").read_text()
        self.assertIn("control --cfg no_device: 0x421af50 lengths [70, 88, 371, 522] against 498, not qualified", log)
        self.assertIn("rebuild reproduces the recorded callee comparisons: 8 call fields reach equal bodies", log)


if __name__ == "__main__":
    unittest.main()
