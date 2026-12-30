"""Replay of RE-001-i3917-bridge-vote-tracker-new (0x3f0e380)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-vote-tracker-new"


class VoteTrackerNew(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("vote_tracker_new_115", PACKET / "verify.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.doc = json.loads((PACKET / "records.json").read_text())

    def test_replay(self):
        self.mod.main([])        # recompares bodies.bin with #115, byte flips and operand omissions

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3917-bridge-vote-tracker-new/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'functions.py', 'objects.py', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/app/Cargo.toml', 'probe/app/src/main.rs', 'probe/support/Cargo.toml', 'probe/support/src/lib.rs', 'probe/votes/Cargo.toml', 'probe/votes/src/l1_map.rs', 'probe/votes/src/lib.rs', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_record(self):
        r = self.doc["records"][0]
        self.assertEqual((r["start"], r["end"], r["component"]), (0x3F0E380, 0x3F0E460, "l1-shared"))
        self.assertEqual((r["bytes"], r["equal_outside_operands"], len(r["relocations"])), (224, 200, 6))
        self.assertEqual(self.doc["controls"], dict(byte_flips_rejected=224, omitted_operands_rejected=6))

    def test_registered(self):
        rows = self.mod.rows_for_registry(self.doc)
        shard = json.loads((ROOT / "research/byte-windows/bridge-p01.json").read_text())
        ids = dict((w["id"], w) for w in shard["windows"])
        for row in rows:
            live = ids[row["id"]]
            orig = live
            while orig != row and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig, row)
            self.assertEqual((live["start"], live["end"], live["target_body_sha256"]),
                             (row["start"], row["end"], row["target_body_sha256"]))


if __name__ == "__main__":
    unittest.main()
