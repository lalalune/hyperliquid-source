"""node-runtime validator -> signer filter_map closure at node 115 0x5a321c0 (issue 3906)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-node-runtime-signer-filter-map"
SHARD = "research/byte-windows/node-runtime-signer-filter-map.json"


class NodeRuntimeSignerFilterMap(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'body.bin', 'offline.log', 'records.json', 'signers.rs', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_window(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("Rejected all 161 single-byte target mutations", run.stdout)

    def test_registered_once(self):
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(SHARD, registry["shards"])
        rec = json.loads((PACKET / "records.json").read_text())["record"]
        [window] = json.loads((ROOT / SHARD).read_text())["windows"]
        self.assertEqual((window["start"], window["end"]), (rec["start"], rec["end"]))
        self.assertEqual(window["component"], "node-runtime")
        self.assertEqual(window["source"]["body_sha256"], rec["source_body_sha256"])
        self.assertEqual(window["target_body_sha256"], rec["target_body_sha256"])


if __name__ == "__main__":
    unittest.main()
