import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-agy-risk-position-b1"
SHARD = ROOT / "research" / "byte-windows" / "agy-risk-position-b1.json"


class AgyRiskPositionB1Test(unittest.TestCase):
    def test_manifest_sha256(self):
        manifest = PACKET / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertEqual({ln.split(None, 1)[1].strip().lstrip('*') for ln in lines if ln.strip()}, {'README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/ext/Cargo.toml', 'crate/ext/src/lib.rs', 'crate/src/bin/pos_merge.rs', 'crate/src/bin/pos_rmp.rs', 'crate/src/lib.rs', 'offline.log', 'records.json', 'verify.py'})
        for line in lines:
            expected, rel = line.split(None, 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Digest mismatch for {rel}")

    def test_verify_offline_and_negative_controls(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("SUMMARY: 3 FDEs, 3057 B total", proc.stdout)
        self.assertIn("2793/2793 fixed-equal", proc.stdout)
        self.assertIn("2793 fixed-byte flip controls", proc.stdout)

    def test_registry_shard_and_pins(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress as bp

        bw_raw = (ROOT / "research" / "byte-windows.json").read_text()
        self.assertEqual(len(bw_raw.splitlines()), 1, "research/byte-windows.json must stay compact single-line")
        bw = json.loads(bw_raw)
        self.assertIn("research/byte-windows/agy-risk-position-b1.json", bw["shards"])
        for rel in (
            "research/work-items/RE-007-node115-agy-risk-position-b1/bodies.bin",
            "research/work-items/RE-007-node115-agy-risk-position-b1/records.json",
        ):
            self.assertIn(rel, bw["evidence_sha256"])
            self.assertEqual(
                bw["evidence_sha256"][rel],
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
            )
        reg = bp.load_registry(ROOT)
        shard_ids = {w["id"] for w in json.loads(SHARD.read_text())["windows"]}
        self.assertEqual(len(shard_ids), 3)
        found = [w for w in reg["windows"] if w["id"] in shard_ids]
        self.assertEqual(len(found), 3)
        # Ensure zero duplicate starts in node115
        starts = [w["start"] for w in reg["windows"] if w.get("target") == "node115"]
        self.assertEqual(len(starts), len(set(starts)))


if __name__ == "__main__":
    unittest.main()
