"""Check the two page cleanup callers and the distinct IO drop paths."""
import json
from pathlib import Path
import subprocess
import sys
import unittest


class PageResultDrop(unittest.TestCase):
    def test_rebuild(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-012-i3911-page-result-drop"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines()[-1], b"registered 2 402 384 378")
        rows = json.loads((packet / "records.json").read_bytes())["records"]
        self.assertEqual([(r["context"]["call"], r["start"], r["edges"][-1]) for r in rows],
                         [(0x26fffe3, 0x26a8070, 0x26ae520), (0x5860b97, 0x57d6ee0, 0x57e1970)])
        for row in rows:
            self.assertEqual(row["edges"][:2], [0x64df4a0] * 2)
            self.assertEqual(row["end"] - row["start"], 201)
