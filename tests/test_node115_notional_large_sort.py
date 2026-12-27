"""Regression checks for the node #115 notional large-sort evidence packet."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-notional-large-sort"


class NotionalLargeSortPacketTests(unittest.TestCase):
    def test_manifest_covers_packet_files(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'records.json', 'verify.py'])
        rows = {}
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            rows[name] = digest
        expected = {"README.md", "records.json", "verify.py"}
        self.assertEqual(set(rows), expected)
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest)

    def test_static_verifier_authenticates_target_and_controls(self):
        result = subprocess.run(
            [sys.executable, str(PACKET / "verify.py"), "--target",
             str(ROOT / "artifacts/node/115/hl-node")],
            cwd=ROOT, check=True, capture_output=True, text=True,
        )
        report = json.loads(result.stdout)
        self.assertEqual(report["task_id"], "RE-007-node115-notional-large-sort")
        self.assertEqual(report["authenticated_fdes"], 5)
        self.assertEqual(report["resolved_call_edges"], 9)
        self.assertEqual(report["corruptions_rejected"], 19)
        self.assertIn("no runtime", report["scope"])


if __name__ == "__main__":
    unittest.main()
