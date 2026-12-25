"""Issue #3922, node #115 write-forwarder cancellation."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-send-raw-cancel"


class SendRawCancel(unittest.TestCase):
    def test_registration(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-evm-rpc.json").read_bytes())
        bodies = (PACKET / "bodies.bin").read_bytes()
        evidence = (PACKET / "records.json").relative_to(ROOT).as_posix()
        offset = 0
        for i, (start, size) in enumerate([(0x174DAD0, 174), (0x174DBA0, 186), (0x174DC60, 146)]):
            live, = [w for w in shard["windows"] if w["start"] == start]
            self.assertEqual(live["end"], start + size)
            window = live
            while window["evidence"] != evidence and "prior_candidate" in window:
                window = window["prior_candidate"]
            self.assertEqual((window["start"], window["end"], window["target_body_sha256"]),
                             (live["start"], live["end"], live["target_body_sha256"]))
            self.assertEqual(window["source"], {
                "path": (PACKET / "bodies.bin").relative_to(ROOT).as_posix(),
                "body_sha256": hashlib.sha256(bodies[offset:offset+size]).hexdigest(),
                "encoding": "binary", "offset": offset, "length": size,
            })
            self.assertEqual(window["evidence"], evidence)
            self.assertEqual(window["relocations"], {"path": evidence, "pointer": ["records", i, "relocations"]})
            offset += size
        self.assertEqual(len(bodies), offset)

    def test_comparison(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True)
        self.assertEqual(run.stdout.count("rejected exchanged callees"), 3)
        for size, raw, edges, dests, sites in [(174, 160, 5, 4, 5), (186, 168, 5, 3, 3), (146, 130, 4, 3, 3)]:
            self.assertIn(f"{size} B raw={raw} non-reloc diffs=0 edges={edges} "
                          f"destinations={dests} LSDA rows={sites}", run.stdout)
