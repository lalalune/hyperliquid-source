"""Replay the eight RE-005 #3912 owned-reader bodies against the pinned ELF."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-run1-buffered-readers"


class BufferedReaders(unittest.TestCase):
    def test_addresses_and_totals(self):
        doc = json.loads((PACKET / "comparison.json").read_text(encoding='utf-8'))
        rows = doc["records"]
        self.assertEqual({r["start"] for r in rows},
                         {0x18138b0, 0x2f98810, 0x399b640, 0x3a14ee0,
                          0x3a651e0, 0x3b5c2e0, 0x3b5e6b0, 0x47eafa0})
        self.assertEqual(len(rows), 8)
        self.assertEqual(sum(r["result"]["raw_equal_bytes"] for r in rows), 16117)
        self.assertEqual(sum(r["result"]["non_relocation_bytes"] for r in rows), 15941)
        self.assertEqual(sum(r["end"] - r["start"] for r in rows), 17605)
        self.assertEqual((PACKET / "bodies.bin").stat().st_size, 17605)

    @unittest.skipUnless(importlib.util.find_spec("elftools"), "replay requires pyelftools")
    def test_elf_and_new_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "candidate.json"
            replay = subprocess.run(
                [sys.executable, "-B", str(PACKET / "check.py"), "--candidate", str(dest)],
                cwd=ROOT, capture_output=True, text=True, check=False)
            self.assertEqual(replay.returncode, 0, replay.stdout + replay.stderr)
            rows = json.loads(dest.read_text(encoding='utf-8'))["windows"]
            self.assertEqual(len(rows), 7)
            self.assertNotIn(0x3a651e0, {w["start"] for w in rows})
            self.assertEqual(sum(w["end"] - w["start"] for w in rows), 11090)
            records = json.loads((PACKET / "comparison.json").read_text(encoding='utf-8'))["records"]
            for w in rows:
                _, index, field = w["relocations"]["pointer"]
                self.assertEqual(w["start"], records[index]["start"])
                self.assertEqual(field, "relocations")
                self.assertEqual(w["source"]["body_sha256"], records[index]["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
