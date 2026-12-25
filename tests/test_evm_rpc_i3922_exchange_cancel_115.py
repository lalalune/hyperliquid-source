"""Issue #3922. Exchange cancellation and the two BTreeMap iterators."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-exchange-cancel"


class ExchangeCancel(unittest.TestCase):
    def test_registration(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-evm-rpc.json").read_bytes())
        live, = [w for w in shard["windows"] if w["start"] == 0x174F420]
        self.assertEqual(live["end"], 0x174F7A8)
        evidence = (PACKET / "records.json").relative_to(ROOT).as_posix()
        row, = json.loads((ROOT / evidence).read_bytes())["records"]
        self.assertEqual(live["target_body_sha256"], row["target_body_sha256"])
        window = live
        while window["evidence"] != evidence and "prior_candidate" in window:
            window = window["prior_candidate"]
        self.assertEqual((window["start"], window["end"], window["target_body_sha256"]),
                         (live["start"], live["end"], live["target_body_sha256"]))
        self.assertEqual(window["evidence"], evidence)
        self.assertEqual(window["relocations"], {"path": evidence, "pointer": ["records", 0, "relocations"]})
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(len(body), 904)
        self.assertEqual(window["source"], {
            "path": (PACKET / "bodies.bin").relative_to(ROOT).as_posix(),
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "encoding": "binary", "offset": 0, "length": 904,
        })
        self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 820)
        self.assertEqual({offset: row["destinations"][symbol]
                          for symbol, offset in row["node_length_offsets"].items()},
                         {0x16A: "0x16f52a0", 0x1C2: "0x16f5650"})

    def test_replay(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True)
        self.assertIn("904 B raw=823 non-reloc diffs=0 edges=21 destinations=10 LSDA rows=10", run.stdout)
        self.assertIn("rejected swapped iterator types", run.stdout)
