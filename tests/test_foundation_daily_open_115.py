"""Replay the DailyLiner constructor, Once dispatch and cleanup evidence."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-daily-liner/open"


class DailyOpen(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())

    def test_replay(self):
        text = subprocess.check_output(
            [sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT
        )
        self.assertEqual(text, (PACKET / "offline.log").read_bytes())
        self.assertIn(b"0x1546700..0x1546a6a", text)
        self.assertIn(b"0x154f2a0 133 132 unequal extent", text)
        self.assertIn(b"rejected_fixed': 750, 'rejected_operand': 124", text)

    def test_rename_rollover_and_exits(self):
        rows = self.doc["behavior"]["cases"]
        self.assertEqual(len(rows), 26)
        for state in (0, 3):
            selected = {r["fault"]: r["events"] for r in rows if r["state"] == state and r["renamed"]}
            prefix = ["first"] + (["once"] if state else []) + ["path", "register", "free-path"]
            self.assertEqual(selected[None], prefix + ["date", "writer", "allocate", "copy", "second"])
            self.assertEqual(selected["register"], prefix + ["resume"])
            self.assertEqual(selected["writer"], prefix + ["date", "writer", "unregister", "resume"])
            self.assertEqual(selected["second"], selected[None]+["free-copy", "close", "unregister", "resume"])
            self.assertEqual(selected["double"], selected[None]+["free-copy", "close", "abort"])
            invalid = [r["events"] for r in rows if r["state"] == state and "/" in r["name"]]
            self.assertEqual(invalid.count(["first", "invalid"]), 3)
            self.assertIn(selected[None], invalid)

    def test_redirected_landing_pads(self):
        saved = list(sys.path)
        try:
            sys.path.insert(0, str(ROOT / "tools"))
            check = runpy.run_path(str(PACKET / "paired.py"))["check_sites"]
        finally:
            sys.path[:] = saved
        redirects = 0
        for frame in self.doc["paired"]:
            length, sites = frame["end"]-frame["start"], frame["sites"]
            check(length, sites)
            for k, row in enumerate(sites):
                if row[2] is not None:
                    bad = [s.copy() for s in sites]
                    bad[k][2] += 1
                    with self.assertRaisesRegex(ValueError, "cleanup regions"):
                        check(length, bad)
                    redirects += 1
        self.assertEqual(redirects, 75)

    def test_control_and_shard(self):
        self.assertEqual(len(bytes.fromhex(self.doc["home_dir_control"]["source"])), 870)
        shard = ROOT / "research/byte-windows/foundation-daily-open.json"
        window, = json.loads(shard.read_bytes())["windows"]
        self.assertEqual((window["start"], window["end"]), (0x1546700, 0x1546A6A))
        proof = ROOT / "research/work-items/RE-009-i3910-liner35"
        prior = json.loads((proof / "prior.json").read_bytes())[0]["row"]
        self.assertEqual(window["prior_candidate"], prior)
        self.assertEqual(prior["source"]["body_sha256"], self.doc["source_body_sha256"])
        digest = "ea471466000d2cfe90a277a4fc1390a5fa42071fb30e7369d94a7079e54762b3"
        self.assertEqual(window["target_body_sha256"], digest)
        self.assertNotIn("relocations", window)
        self.assertEqual(window["source"], {
            "path": "research/work-items/RE-009-i3910-liner35/placed.bin",
            "encoding": "binary", "offset": 0, "length": 874, "body_sha256": digest,
        })
        placed = (proof / "placed.bin").read_bytes()[0:874]
        self.assertEqual(sha256(placed).hexdigest(), digest)
        self.assertEqual(len(self.doc["relocations"]), 31)
        self.assertEqual(len(bytes.fromhex(self.doc["lsda"]["bytes"])), 64)
