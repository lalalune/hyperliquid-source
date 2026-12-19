"""Replay both slow paths and check the normal and exceptional release edges."""
import json
from pathlib import Path
import subprocess
import sys
import unittest


class ArcReleasePair(unittest.TestCase):
    def test_paths(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-arc-release-pair"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines()[-1], b"registered 2 200 174 168")
        rows = json.loads((packet / "records.json").read_bytes())["records"]
        self.assertEqual([r["start"] for r in rows], [0x5a8c9f0, 0x5a8e750])
        for row, helper, count in zip(rows, [0x5a50a10, 0x5a59fb0], [28, 6]):
            self.assertEqual(row["edges"], [helper, 0x64df4a0, 0x64df4a0, 0x63f0a50])
            refs = row["context"]["references"]
            self.assertEqual(len({ref[1] for ref in refs}), count)
            self.assertEqual(sum(ref[2] == "jmp" for ref in refs), 1)
