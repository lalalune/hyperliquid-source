"""Node #115 delayed-channel and disable task tables."""
from pathlib import Path
import json
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-scheduled-task-tables"


class ScheduledTaskTables(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.tables = {row["role"]: row for row in cls.doc["tables"]}
        cls.compiler = json.loads((PACKET / "compiler.json").read_bytes())

    def test_replay(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("3 tables 96 raw-equal bytes", result.stdout)
        self.assertEqual(self.doc["controls"], dict(byte=96, moved=6, omitted=6, substituted=6))

    def test_two_channel_instantiations(self):
        for task, cap, addr, drop, poll, receive, send in [
            ("stream", 264, 0x6451AB8, 0x2DE04B0, 0x2E075F0, 0x2CDDEB0, 0x2CEE110),
            ("client", 280, 0x6451AD8, 0x2DDFD00, 0x2E071C0, 0x2CE0F40, 0x2CED920),
        ]:
            row = self.tables[task]
            self.assertEqual((row["address"], row["reads"]), (addr, [493]))
            for mode in ("builders", "workers"):
                source = self.compiler[mode][task]
                self.assertEqual(struct.unpack("<4Q", bytes.fromhex(source["body"])), (0, cap, 8, 0))
                self.assertEqual([m["offset"] for m in source["methods"]], [0, 24])
            self.assertEqual([m["addend"] for m in row["relocations"]], [drop, poll])
            runs = row["builds"]
            self.assertEqual(runs["builders"]["parent"]["result"], "matched")
            self.assertEqual(runs["builders"]["poll"]["result"], "extent mismatch")
            self.assertEqual(len(runs["workers"]["parent"]["comparison"]["non_relocation_difference_offsets"]), 49)
            self.assertTrue(all(run["drop"]["result"] == "matched" for run in runs.values()))
            self.assertEqual(runs["workers"]["poll"]["result"], "matched")
            calls = runs["workers"]["calls"]
            self.assertEqual((calls["receive"]["address"], calls["receive"]["result"]), (receive, "matched"))
            self.assertEqual(calls["send"]["address"], send)
            self.assertNotEqual(calls["send"]["result"], "matched")

    def test_disable_in_one_build(self):
        table = self.tables["disable"]
        self.assertEqual((table["address"], table["reads"]), (0x64B8AC8, [349, 489]))
        run = table["builds"]["builders"]
        for name, addr in [("parent", 0x5A6CFB0), ("drop", 0x5A59220), ("poll", 0x5A6D200)]:
            self.assertEqual((run[name]["address"], run[name]["result"]), (addr, "matched"))
            self.assertEqual(run[name]["unwind_differences"], [])
