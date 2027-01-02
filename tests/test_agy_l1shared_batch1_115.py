"""Unit tests for RE-001-node115-agy-l1shared-batch1 (5 l1-shared FDEs, +3,452 B)."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-agy-l1shared-batch1"
SHARD = ROOT / "research/byte-windows/agy-l1shared-batch1.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class TestAgyL1SharedBatch1(unittest.TestCase):
    def test_manifest_sha256_complete_and_valid(self):
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        lines = [l.strip() for l in manifest.read_text(encoding='utf-8').splitlines() if l.strip()]
        seen = set()
        for line in lines:
            digest, rel = line.split("  ", 1)
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"missing {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(digest, actual, f"digest mismatch for {rel}")
            seen.add(rel)
        on_disk = {
            str(p.relative_to(PACKET))
            for p in PACKET.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(seen, on_disk)

    def test_offline_verification_and_negative_controls(self):
        sys.path.insert(0, str(PACKET))
        import verify as batch_verify  # noqa: E402
        doc = batch_verify.check_offline_only()
        self.assertEqual(len(doc["records"]), 5)
        self.assertEqual(sum(r["size"] for r in doc["records"]), 3452)

    def test_shard_registered_pinned_and_disjoint(self):
        shard = json.loads(SHARD.read_text(encoding='utf-8'))
        self.assertEqual(shard["schema_version"], 1)
        self.assertEqual(len(shard["windows"]), 5)
        bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        self.assertIn("research/byte-windows/agy-l1shared-batch1.json", bw["shards"])
        for rel in (
            "research/work-items/RE-001-node115-agy-l1shared-batch1/bodies.bin",
            "research/work-items/RE-001-node115-agy-l1shared-batch1/records.json",
        ):
            self.assertEqual(
                bw["evidence_sha256"][rel],
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
            )
        reg = byte_progress.load_registry(ROOT)
        our_ids = {w["id"] for w in shard["windows"]}
        our_starts = {w["start"] for w in shard["windows"]}
        found = [w for w in reg["windows"] if w["id"] in our_ids]
        self.assertEqual(len(found), 5)
        node115_starts = [w["start"] for w in reg["windows"] if w.get("target") == "node115" and w["start"] in our_starts]
        self.assertEqual(len(node115_starts), 5)


if __name__ == "__main__":
    unittest.main()
