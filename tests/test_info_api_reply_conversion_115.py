"""One response conversion FDE, including the identical-byte wrong-callee control."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-i3921-info-api-reply-conversion-115"


class ReplyConversion(unittest.TestCase):
    def test_comparison(self):
        log = subprocess.check_output([sys.executable, PACKET / "verify.py", "--self-test"], text=True)
        self.assertIn("PASS 1 FDE, 401 bytes, 9 relocations, 5 call sites", log)
        self.assertIn("rejected wrong converter, identical object bytes - call mapping", log)
        self.assertEqual(log.count("rejected "), 6)

    def test_registration(self):
        windows = json.loads((ROOT / "research/byte-windows/fp-info-api.json").read_bytes())["windows"]
        window, = [w for w in windows if w["start"] < 0x2B92721 and w["end"] > 0x2B92590]
        row, = json.loads((PACKET / "records.json").read_bytes())["records"]
        self.assertEqual(window["id"], row["id"])
        cand = window.get("prior_candidate", window)
        self.assertEqual(cand["source"]["body_sha256"], row["source_body_sha256"])
        self.assertEqual(cand["relocations"], dict(path=str(PACKET.relative_to(ROOT) / "records.json"),
                                                   pointer=["records", 0, "relocations"]))
