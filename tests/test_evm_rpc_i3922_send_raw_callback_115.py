"""Static regression checks for the #115 write-forwarder callback. MIT."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-send-raw-callback"


class SendRawCallbackTest(unittest.TestCase):
    def test_replay(self):
        output = subprocess.check_output(
            [sys.executable, "-B", PACKET / "verify.py", "--self-test"], text=True)
        self.assertIn("PASS 1023 B, 13 distinct destinations, 0 non-relocation diffs, "
                      "2 vtables, 16 corruptions rejected", output)

    def test_unplaced_windows(self):
        data = (PACKET / "bodies.bin").read_bytes()
        rows = json.loads((PACKET / "records.json").read_bytes())["records"]
        shard = json.loads((ROOT / "research/byte-windows/fp-evm-rpc.json").read_bytes())
        self.assertEqual([r["start"] for r in rows],
                         [0x16B3D20, 0x16B60B0, 0x16B85B0, 0x16BA1B0, 0x16BA380])
        self.assertEqual(sum(r["comparison"]["raw_equal_bytes"] for r in rows), 869)
        self.assertEqual(sum(len(r["call_sites"]) for r in rows), 19)
        for i, row in enumerate(rows):
            win, = [w for w in shard["windows"] if w["start"] == row["start"]]
            self.assertEqual(win["end"], row["end"])
            self.assertEqual(win["source"]["path"], str((PACKET / "bodies.bin").relative_to(ROOT)))
            self.assertEqual(win["source"]["offset"], row["source_offset"])
            self.assertEqual(win["relocations"], {
                "path": str((PACKET / "records.json").relative_to(ROOT)),
                "pointer": ["records", i, "relocations"]})
            for rel in row["relocations"]:
                off = row["source_offset"] + rel["offset"]
                self.assertEqual(data[off:off+4], bytes(4))

    def test_evidence(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want)
        log = (PACKET / "offline.log").read_text()
        self.assertIn("rejected two captured Arcs", log)
        self.assertIn("rejected extra Arc across await at 0x16ba380 (296 B)", log)
