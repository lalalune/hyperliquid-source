"""Node #115 bridge identity wave 1: rebuild, byte comparison, controls, manifest, registry."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / 'tools'))
from byte_progress import load_registry  # noqa: E402
PACKET = REPO / "research" / "work-items" / "RE-011-node115-bridge-identity-wave1"
PREFIX = "node115-bridge-id-w1-"


class BridgeIdentityWave1Test(unittest.TestCase):
    def test_rebuild_matches_target_and_controls_reject(self):
        done = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--self-test"],
                              cwd=REPO, capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("1 bridge FDE windows, 403 B, 1 relocation-qualified, 0 raw-equal, 0 unmatched", done.stdout)
        self.assertIn("non-relocation bytes equal 335/335, rebuild reproduced, negative controls 6/6", done.stdout)

    def test_manifest_matches_files(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'comparison.log', 'config.json', 'records.json', 'register.py', 'target-disassembly.txt', 'verify.py'})
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertEqual(len(rows), 8)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_are_bridge_only_and_bound_to_node115(self):
        document = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(document["target"]["sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual({record["component"] for record in document["records"]}, {"bridge"})
        self.assertEqual([record["start"] for record in document["records"]],
                         [0x44D83F0])
        self.assertTrue(all(record["relocation_qualified"] and not record["non_relocation_difference_offsets"]
                            for record in document["records"]))

    def test_registry_rows_agree_with_records(self):
        registry = load_registry(REPO)
        rows = {item["id"]: item for item in registry["windows"] if item["id"].startswith(PREFIX)}
        document = json.loads((PACKET / "records.json").read_text())
        if not rows:
            record, = document["records"]
            linked, = [w for w in registry["windows"] if w["start"] == record["start"]]
            self.assertEqual(linked["id"], "node115-i3917-bridge-withdraw-44d83f0")
            self.assertEqual((linked["component"], linked["end"]), ("bridge", record["end"]))
            self.assertEqual(linked["target_body_sha256"], record["target_body_sha256"])
            self.assertEqual(linked["source"]["body_sha256"], record["target_body_sha256"])
            return
        self.assertEqual(set(rows), {record["id"] for record in document["records"]})
        for record in document["records"]:
            item = rows[record["id"]]
            self.assertEqual((item["component"], item["start"], item["end"], item["target_body_sha256"]),
                             ("bridge", record["start"], record["end"], record["target_body_sha256"]))
            self.assertEqual(item["source"]["body_sha256"], record["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
