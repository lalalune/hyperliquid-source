"""Recheck the node 115 windows of rust-core part 6 for the derived Clone of the book UntriggeredOrder (0x3916cd0, 0x5205190)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-rust-core-p06-u64-record-clone"
SHARD = ROOT / "research/byte-windows/rust-core-p06-untriggered-order-clone.json"
EXTENTS = [(0x38DE120, 0x38DE448), (0x3916CD0, 0x391727A), (0x5205190, 0x520573A), (0x5944C30, 0x5944F58)]


class RustCoreP06UntriggeredOrderClone(unittest.TestCase):
    def test_saved_bodies_verify(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 4 windows 4516 bytes 4343 raw-equal", run.stdout)

    def test_shard_matches_census(self):
        census = json.loads((PKT / "census.json").read_text())
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], EXTENTS)
        self.assertEqual([(w["start"], w["end"]) for w in census["windows"]], EXTENTS)
        self.assertEqual([(w["component"], w.get("dependency")) for w in shard], [("orderbook", None)] * 4)
        def orig_sha(w):
            cur = w
            while isinstance(cur, dict) and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            return cur["source"]["body_sha256"]
        self.assertEqual(len({orig_sha(w) for w in shard}), 2)
        for w in shard:
            self.assertIn("inferred from layout", w["label"])
        self.assertIn("filter_map closure", shard[0]["label"])

    def test_build_is_repo_relative(self):
        self.assertIn("codegen-units = 16", (PKT / "probe/Cargo.toml").read_text())
        for name in ("Cargo.toml", "rec/Cargo.toml", "hl/Cargo.toml"):
            self.assertNotIn("/home/", (PKT / "probe" / name).read_text())


if __name__ == "__main__":
    unittest.main()
