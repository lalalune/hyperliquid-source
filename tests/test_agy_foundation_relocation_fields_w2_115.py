"""Tests for RE-001 node #115 foundation audited relocation-field placement wave 2 (8 windows)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-agy-foundation-relocation-fields-w2"


class TestAgyFoundationRelocationFieldsW2115(unittest.TestCase):
    def test_manifest_and_verify_self_test(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-agy-foundation-relocation-fields-w2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'placed.bin', 'pre_promotion.json', 'records.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            h, fn = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / fn).read_bytes()).hexdigest(), h, fn)
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SELF-TEST PASS: 8 windows (32365/32365 B raw-equal", r.stdout)

    def test_shards_point_to_placed_raw_equal(self) -> None:
        rec_doc = json.loads((PKT / "records.json").read_bytes())
        for row in rec_doc["records"]:
            shard_doc = json.loads((ROOT / row["shard"]).read_bytes())
            matches = [w for w in shard_doc["windows"] if w["id"] == row["id"]]
            self.assertEqual(len(matches), 1, row["id"])
            w = matches[0]
            self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
            self.assertIsNone(w.get("relocations"))
            self.assertIn("prior_candidate", w)


if __name__ == "__main__":
    unittest.main()
