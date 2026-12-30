"""Offline checks of RE-004-node115-fill-status (0x5a22910 and 0x5a22c10, #3908)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-fill-status"
SHARD = ROOT / "research/byte-windows/assets-p02.json"


class FillStatusTest(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split(None, 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-fill-status/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/l1/src/fills.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/perp_meta.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/spot_meta.rs', 'harness/status.rs', 'offline.log', 'rebuild_match.py', 'records.json', 'verify.py'])

    def test_recorded_bodies_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("9 negative controls rejected", run.stdout)
        self.assertIn("rejected: flipped body byte (bytes differ outside relocations)", run.stdout)
        self.assertIn("constants compared: 19", run.stdout)
        self.assertIn("PASS: 2 FDEs, 1499 B compared, 1409 raw-equal, 112 relocation bytes, 0 other differences", run.stdout)

    def test_registered_windows(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([r["start"] for r in records], [0x5A22910, 0x5A22C10])
        for r in records:
            w, = [w for w in shard if w["start"] < r["end"] and w["end"] > r["start"]]
            self.assertEqual((w["id"], w["start"], w["end"], w["component"]),
                             ("node115-fp-i3908-p02v-%x" % r["start"], r["start"], r["end"], "assets"))
            self.assertNotIn("comparison_mode", w)
            self.assertNotIn("unmatched", w["label"])
            self.assertEqual(w.get("prior_candidate", w)["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(w["target_body_sha256"], r["target_sha256"])


if __name__ == "__main__":
    unittest.main()
