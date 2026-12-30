"""RE-009: Node #115 ABCI Batch 1 verification tests (pure Python stdlib)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-agy-abci-b1"
SHARD = "research/byte-windows/agy-abci-b1.json"


class AgyAbciBatch1Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-agy-abci-b1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/base/Cargo.toml', 'crate/base/src/lib.rs', 'crate/src/lib.rs', 'crate/src/main.rs', 'crate/src/tracker.rs', 'crate/src/users.rs', 'records.json', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_verify_stored_and_controls(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("PASS check: 4 windows (10476 B)", run.stdout)

    def test_registered_and_pinned(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(SHARD, reg["shards"])
        for fname in ("bodies.bin", "records.json"):
            rel = f"research/work-items/{PACKET.name}/{fname}"
            self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((PACKET / fname).read_bytes()).hexdigest())
        shard_windows = json.loads((ROOT / SHARD).read_text())["windows"]
        self.assertEqual(len(shard_windows), 4)
        self.assertEqual(
            [w["start"] for w in shard_windows],
            [0x5376540, 0x5376F80, 0x28AC490, 0x28ACED0],
        )
        for w in shard_windows:
            self.assertIn(w["component"], ("abci", "l1-shared"))
            self.assertEqual(w["target"], "node115")
            self.assertNotIn("dependency", w)

    def test_zero_crates_io_deps(self):
        lock_txt = (PACKET / "crate/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_txt)


if __name__ == "__main__":
    unittest.main()
