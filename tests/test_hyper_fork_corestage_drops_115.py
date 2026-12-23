"""hyper-fork client drops (tokio CoreStage 0x15de9c0, 0x15dfe00 and four more) rebuilt from the hyper-fork harness qualify against node 115 (Refs 11389)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import registered_owner  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-hyper-fork-corestage-drops"
PREFIX = "node115-i11389-hfcs-"


class HyperForkCoreStageDrops115Test(unittest.TestCase):
    def test_verify_and_registry(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "match.py")], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stderr)
        log = (PACKET / "offline.log").read_text()
        self.assertIn(done.stdout, log)
        self.assertIn("6 windows, 2098 bytes, 1897 raw-equal bytes", done.stdout)
        doc = json.loads((PACKET / "census.json").read_text())
        registry = registered_owner.registry_windows(ROOT)
        rows = {r["start"]: registered_owner.owner(registry, r["start"], r["end"], r["target_body_sha256"])
                for r in doc["records"]}
        self.assertEqual(sorted(rows), [0x15DE9C0, 0x15DFE00, 0x16F2B70, 0x2311D60, 0x24B6150, 0x2A98950])
        # Later packets with named sources own the four other functions.
        mine = {start: w for start, w in rows.items() if w["id"].startswith(PREFIX)}
        self.assertEqual(sorted(mine), [0x15DE9C0, 0x15DFE00])
        self.assertTrue(all(w["dependency"] == "vendored-crates" for w in rows.values()))
        self.assertIn("MaybeHttpsStream", mine[0x15DFE00]["label"])
        self.assertIn("not determined", mine[0x15DE9C0]["label"])


if __name__ == "__main__":
    unittest.main()
