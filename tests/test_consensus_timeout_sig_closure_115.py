"""consensus timeout-certificate signature closure at node 115 0x5942cc0 (issue 3906)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-timeout-sig-closure"
SHARD = "research/byte-windows/consensus-timeout-sig-closure.json"


class ConsensusTimeoutSigClosure(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'body.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_window(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("Rejected all 249 single-byte target mutations", run.stdout)

    def test_registered_once(self):
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(SHARD, registry["shards"])
        rec = json.loads((PACKET / "records.json").read_text())["record"]
        [window] = json.loads((ROOT / SHARD).read_text())["windows"]
        self.assertEqual((window["start"], window["end"]), (rec["start"], rec["end"]))
        self.assertEqual(window["component"], "consensus")
        orig = window
        while orig["source"]["body_sha256"] != rec["source_body_sha256"] and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual(orig["source"]["body_sha256"], rec["source_body_sha256"])
        self.assertEqual(window["target_body_sha256"], rec["target_body_sha256"])


if __name__ == "__main__":
    unittest.main()
