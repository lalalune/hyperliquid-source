"""#3916: the oracle mark clamp 0x38ba5d0 is compared over its whole #115 extent (no build)."""
import importlib.util
import json
import sys
import unittest
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402

PACKET = ROOT / "research/work-items/RE-007-risk-oracle-clamp-exact-115"


class ClampExtent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("risk_oracle_clamp_exact", PACKET / "verify.py")
        cls.v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.v)
        cls.node = cls.v.Node()
        cls.target = cls.node.read(cls.v.START, cls.v.END - cls.v.START)
        cls.body = (PACKET / "batch.bin").read_bytes()
        cls.row, = json.loads((PACKET / "records.json").read_text())["records"]
        cls.fields = [(b["offset"], r["kind"], b["name"]) for b, r in zip(cls.row["built"], cls.row["relocations"])]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-risk-oracle-clamp-exact-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'batch.bin', 'heap.rs', 'main.rs', 'offline.log', 'records.json', 'register.py', 'replay.rs', 'support/Cargo.toml', 'support/lib.rs', 'verify.py'])
        lines = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertGreater(len(lines), 8)
        for digest, name in lines:
            self.assertEqual(sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_whole_extent(self):
        diffs = self.v.compare(self.body, self.fields, self.target)
        self.assertEqual(len(self.body) - len(diffs), self.row["raw_equal"])
        self.assertEqual(bp.digest(self.body), self.row["source_body_sha256"])
        self.assertEqual(bp.digest(self.target), self.row["target_body_sha256"])
        self.assertTrue(bp.compare(self.body, self.target, self.row["relocations"])["relocation_qualified"])

    def test_destinations(self):
        self.assertEqual(self.node.destinations(self.target), self.row["destinations"])

    def test_every_control_is_refused(self):
        self.assertEqual(self.v.controls(self.body, self.fields, self.target), self.row["controls_rejected"])

    def test_registered_without_mismatch(self):
        w, = [w for w in bp.load_registry(ROOT)["windows"] if w["target"] == "node115" and w["start"] == self.v.START]
        self.assertNotIn("comparison_mode", w)
        self.assertEqual((w["component"], w["end"]), ("risk", self.v.END))


if __name__ == "__main__":
    unittest.main()
