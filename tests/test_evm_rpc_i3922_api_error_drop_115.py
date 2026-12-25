"""Issue #3922. Only the outer node #115 destructor gets new credit."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-api-error-drop"


class ApiErrorDrop(unittest.TestCase):
    def test_registration(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-evm-rpc.json").read_bytes())
        evidence = (PACKET / "records.json").relative_to(ROOT).as_posix()
        live, = [w for w in shard["windows"] if w["start"] == 0x17041E0]
        self.assertEqual((live["start"], live["end"]), (0x17041E0, 0x170435B))
        window = live
        while window["evidence"] != evidence and "prior_candidate" in window:
            window = window["prior_candidate"]
        self.assertEqual(window["evidence"], evidence)
        self.assertEqual((window["start"], window["end"], window["target_body_sha256"]),
                         (live["start"], live["end"], live["target_body_sha256"]))
        rows = json.loads((ROOT / evidence).read_bytes())["records"]
        self.assertEqual([r["registered_here"] for r in rows], [True, False, False])
        self.assertEqual(window["target_body_sha256"], rows[0]["target_body_sha256"])
        self.assertEqual(window["relocations"], {"path": evidence, "pointer": ["records", 0, "relocations"]})
        body = (PACKET / "bodies.bin").read_bytes()[:379]
        self.assertEqual(window["source"], {
            "path": (PACKET / "bodies.bin").relative_to(ROOT).as_posix(),
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "encoding": "binary", "offset": 0, "length": 379,
        })
        self.assertEqual(rows[0]["comparison"]["equal_non_relocation_bytes"], 347)
        self.assertEqual(rows[0]["jump_offsets"][34], 0x17042BF - 0x17041E0)

    def test_replay(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True)
        self.assertIn("379 B raw=353 non-reloc diffs=0 edges=8 destinations=5 jumps=36", run.stdout)
        self.assertEqual(run.stdout.count("registered here=False"), 2)
        self.assertIn("rejected exchanged helpers", run.stdout)
        self.assertIn("rejected wrong table", run.stdout)
